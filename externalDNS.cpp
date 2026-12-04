/* DNS server + forwarder
 *
 * asynchronous pass-through forwarder (replaces the serial, rebuild-the-answer design)
 *
 * Two raw lwIP UDP pcbs: dnsPcb (clients -> :53) and upPcb (one ephemeral port for all upstream
 * traffic). Their receive callbacks run in the lwIP thread and only copy each datagram into a
 * 128-slot PSRAM queue; dnsTask processes the queue and sends with udp_sendto() under the core
 * lock. This bypasses the lwIP socket receive mailbox, which holds only 6 datagrams and silently
 * dropped every query beyond the 6th in a burst (Wi-Fi aggregation delivers bursts).
 * - Blocked names get a synthesized answer (A 0.0.0.0, AAAA ::, other types NODATA).
 * - Everything else is forwarded unchanged (only the transaction ID is rewritten) and the
 *   upstream reply is relayed unchanged, so every record type, all addresses, CNAME chains
 *   and real TTLs reach the client.
 * - Many queries are in flight at once, so one slow or lost upstream reply no longer stalls
 *   every other client.
 * - Replies are cached in PSRAM (set-associative, keyed by question + EDNS/CD/DO flags),
 *   honouring the upstream TTL, with TTLs aged on every cache hit.
 * - Upstream: ST_ns1 then ST_ns2 on timeout/SERVFAIL; the primary is swapped after repeated
 *   timeouts. Client EDNS buffer size is clamped to 1232 because lwIP here cannot reassemble
 *   fragmented UDP. Non-EDNS clients get oversized answers trimmed to 512 bytes instead of TC.
 * - DNS rebinding protection: a public name whose answer contains a private / loopback / link-local
 *   address gets an empty answer instead (allow-list rebindOk, e.g. plex.direct).
 * The synchronous resolveDomainStatus() path is kept for the web UI's "Add Domain" check.
 */
//
// dateno1 2026
// s60sc 2026
// additional rework by PoloB12

#include "appGlobals.h"
#include <lwip/sockets.h>
#include <lwip/udp.h>
#include <lwip/pbuf.h>
#include <lwip/tcpip.h>

#define DNS_DEFAULT_PORT   53
#define MAX_HOSTNAME       256    // longest name we accept from clients
#define RESOLVE_TIMEOUT_MS 2000   // synchronous path, per upstream server
#define MAX_PKT            1500   // receive buffer, one ethernet frame
#define EDNS_MAX           1232   // max EDNS UDP payload advertised upstream (no IP reassembly)
#define PLAIN_MAX          512    // reply limit for clients without EDNS
#define MAX_PENDING        128    // concurrent upstream queries (match RXQ_LEN, else bursts get SERVFAIL)
#define RXQ_LEN            128    // received datagrams waiting for dnsTask (64 dropped bursts > 64 on Ethernet)
#define QUERY_MAX          540    // stored forwarded query (client query + added OPT)
#define UP_TIMEOUT_MS      2000   // per upstream attempt
#define UP_TRIES           2      // attempts per query (primary, then other server)
#define SWAP_AFTER         3      // consecutive timeouts before swapping primary server
#define UP_REBIND_COOLDOWN_MS 15000 // min interval between upstream UDP socket rebinds
#if CONFIG_IDF_TARGET_ESP32
#define CACHE_SLOTS        128     // ESP32 usually have 4MB PSRAM
#else
#define CACHE_SLOTS        1024   // power of 2
#endif
#define CACHE_WAYS         4
#define CACHE_DATA         500    // largest cached reply
#define TTL_MIN            5      // do not cache shorter TTLs (s)
#define TTL_MAX            3600   // cap positive TTL (s)
#define NEG_TTL_MAX        120    // cap NXDOMAIN / NODATA TTL (s)
#define NODATA_TTL         30     // negative answer without SOA (s)
#define SYNTH_TTL          60     // TTL of synthesized answers (s)
#define PAUSE_TTL          30     // max TTL for blocklisted names answered during a pause (s)

#define TYPE_A    1
#define TYPE_AAAA 28
#define TYPE_OPT  41

typedef struct {
  uint32_t ip;          // network order
  uint16_t port;        // host order
} Peer;

#define KF_EDNS 1
#define KF_CD   2
#define KF_DO   4
#define KF_NORD 8   // RD=0 queries get a different answer, keep them out of the RD=1 entry

typedef struct {
  bool used;
  uint8_t tries;
  uint8_t srv;          // index of server last sent to
  uint8_t keyFlags;
  bool addedOpt;        // OPT appended by us for a non-EDNS client after a truncated reply
  bool capTtl;          // blocklisted name forwarded during a pause: keep client caching short
  uint16_t upId, cliId;
  uint16_t qlen, qEnd;
  uint32_t deadline;
  uint32_t hash;
  uint32_t srvAddr;     // network order, address the query was sent to
  Peer cli;
  uint8_t query[QUERY_MAX];
} Pending;

typedef struct {
  uint32_t hash;
  uint32_t stored;      // millis() when stored
  uint32_t expiry;      // millis() when stale
  uint16_t len, qEnd;   // len 0 = empty slot
  uint8_t data[CACHE_DATA];
} CacheSlot;

typedef struct {
  uint16_t len;
  uint8_t fromUpstream;
  Peer from;
  uint8_t data[MAX_PKT];
} RxSlot;

static struct udp_pcb* dnsPcb = NULL;
static struct udp_pcb* upPcb = NULL;
static RxSlot* rxSlots = NULL;
static QueueHandle_t rxQueue = NULL;   // indices of filled slots
static QueueHandle_t freeQueue = NULL; // indices of free slots
static volatile uint32_t statDropped = 0;
static volatile uint32_t statRefused = 0; // queries from non-local addresses ignored
static Pending* pending = NULL;
static CacheSlot* cache = NULL;
static uint8_t primarySrv = 0;
static uint8_t srvTimeouts[2] = {0, 0};
static uint32_t statQueries = 0, statHits = 0, statForwarded = 0, statTimeouts = 0, statRebind = 0;
bool rebindProtect = true;
char rebindAllow[IN_FILE_NAME_LEN] = "plex.direct";
static uint8_t txbuf[MAX_PKT];
static uint8_t swapCount = 0;
static uint32_t lastRebindMs = 0;
static struct udp_pcb* udpOpen(uint16_t port, void* arg);

static void rebindUpstreamPcb() {
  // Rebind helper & serverTimedOut()
  uint32_t now = millis();
  if (now - lastRebindMs < UP_REBIND_COOLDOWN_MS) return;
  lastRebindMs = now;
  uint16_t oldPort = 0, newPort = 0;
  LOCK_TCPIP_CORE();
  struct udp_pcb* next = udpOpen(0, (void*)1);
  if (next) {
    if (upPcb) {
      oldPort = upPcb->local_port;
      udp_remove(upPcb);
    }
    upPcb = next;
    newPort = upPcb->local_port;
  }
  UNLOCK_TCPIP_CORE();
  if (next) {
    srvTimeouts[0] = 0;
    srvTimeouts[1] = 0;
    swapCount = 0;
    LOG_WRN("Rebound DNS upstream UDP socket (port %u -> %u) after repeated timeouts", oldPort, newPort);
  }
}

static void udpSend(struct udp_pcb* pcb, const uint8_t* data, int len, const Peer* to) {
  // send from dnsTask: raw API needs the lwIP core lock
  struct pbuf* pb = pbuf_alloc(PBUF_TRANSPORT, len, PBUF_RAM);
  if (!pb) return;
  pbuf_take(pb, data, len);
  ip_addr_t dst;
  ip_addr_set_ip4_u32(&dst, to->ip);
  LOCK_TCPIP_CORE();
  udp_sendto(pcb, pb, &dst, to->port);
  UNLOCK_TCPIP_CORE();
  pbuf_free(pb);
}

static inline void sendClient(const uint8_t* data, int len, const Peer* cli) { udpSend(dnsPcb, data, len, cli); }

/************************ packet helpers **************************/

static inline uint16_t rd16(const uint8_t* p) { return ((uint16_t)p[0] << 8) | p[1]; }
static inline void wr16(uint8_t* p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xFF; }
static inline uint32_t rd32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void wr32(uint8_t* p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

/* Parse the QNAME starting at 'offset' into dotted text form.
 * Returns offset just past the terminating root label, or -1 on malformed
 * input (overrun, compression pointer, empty). Bounds-checked throughout. */
int parseDNSname(uint8_t *packet, int offset, char *out, int outSize, int pktLen) {
  int i = 0;
  while (offset < pktLen && packet[offset] != 0) {
    int len = packet[offset++];
    if ((len & 0xC0) == 0xC0) return -1;      // pointers illegal in question section
    if (offset + len > pktLen) return -1;
    if (i + len + 2 >= outSize) return -1;    // reserve room for '.' + NUL
    for (int j = 0; j < len; j++) out[i++] = packet[offset++];
    out[i++] = '.';
  }
  if (i == 0 || offset >= pktLen) return -1;  // empty/unterminated name
  out[i - 1] = '\0';                          // strip trailing dot
  return offset + 1;
}

static int skipName(const uint8_t* p, int off, int len) {
  // skip a possibly compressed name, return offset after it or -1
  while (off < len) {
    uint8_t l = p[off];
    if (l == 0) return off + 1;
    if ((l & 0xC0) == 0xC0) return (off + 2 <= len) ? off + 2 : -1;
    if (l & 0xC0) return -1;
    off += l + 1;
  }
  return -1;
}

static int questionEnd(const uint8_t* p, int len) {
  // offset after the single question, or -1
  if (len < 12 || rd16(p + 4) != 1) return -1;
  int off = skipName(p, 12, len);
  if (off < 0 || off + 4 > len) return -1;
  return off + 4;
}

static int rrAt(const uint8_t* p, int off, int len, int* typeOff) {
  // resource record at off: *typeOff = offset of its TYPE field, returns offset after it or -1
  off = skipName(p, off, len);
  if (off < 0 || off + 10 > len) return -1;
  *typeOff = off;
  off += 10 + rd16(p + off + 8);
  return (off <= len) ? off : -1;
}

static inline int rrTotal(const uint8_t* p) { return rd16(p + 6) + rd16(p + 8) + rd16(p + 10); }

static uint32_t keyHash(const uint8_t* p, int qEnd, uint8_t flags) {
  // FNV-1a over lowercased name, exact qtype/qclass, key flags
  uint32_t h = 2166136261u;
  for (int i = 12; i < qEnd; i++) {
    uint8_t c = p[i];
    if (i < qEnd - 4 && c >= 'A' && c <= 'Z') c += 32;
    h = (h ^ c) * 16777619u;
  }
  return (h ^ flags) * 16777619u;
}

static bool sameQuestion(const uint8_t* a, int aEnd, const uint8_t* b, int bEnd) {
  if (aEnd != bEnd) return false;
  for (int i = 12; i < aEnd - 4; i++) if (tolower(a[i]) != tolower(b[i])) return false;
  return !memcmp(a + aEnd - 4, b + bEnd - 4, 4);
}

static int findOpt(const uint8_t* p, int len, int qEnd) {
  // offset of the OPT record's TYPE field, -1 if none, -2 if malformed
  int total = rrTotal(p), off = qEnd, t;
  for (int i = 0; i < total; i++) {
    off = rrAt(p, off, len, &t);
    if (off < 0) return -2;
    if (rd16(p + t) == TYPE_OPT) return t;
  }
  return -1;
}

/************************ synthesized replies **************************/

static int replyHeader(const uint8_t* q, int qEnd, uint8_t* tx, uint8_t rcode, uint16_t ancount) {
  // header + question copied from query, response flags, no OPT
  memcpy(tx, q, qEnd);
  tx[2] = 0x80 | (q[2] & 0x01);               // QR, keep RD
  tx[3] = 0x80 | (rcode & 0x0F);              // RA
  wr16(tx + 4, 1);
  wr16(tx + 6, ancount);
  wr16(tx + 8, 0);
  wr16(tx + 10, 0);
  return qEnd;
}

static int appendAddr(uint8_t* tx, int off, uint16_t type, const uint8_t* addr) {
  int alen = (type == TYPE_A) ? 4 : 16;
  tx[off++] = 0xC0; tx[off++] = 0x0C;         // pointer to question name
  wr16(tx + off, type); off += 2;
  wr16(tx + off, 1); off += 2;                // CLASS IN
  wr32(tx + off, SYNTH_TTL); off += 4;
  wr16(tx + off, alen); off += 2;
  memcpy(tx + off, addr, alen);
  return off + alen;
}

static int synthAddress(const uint8_t* q, int qEnd, uint16_t qtype, uint8_t* tx, const uint8_t* v4, const uint8_t* v6) {
  // A / AAAA answer, any other type NODATA
  bool isAddr = (qtype == TYPE_A || qtype == TYPE_AAAA);
  int off = replyHeader(q, qEnd, tx, 0, isAddr ? 1 : 0);
  if (isAddr) off = appendAddr(tx, off, qtype, qtype == TYPE_A ? v4 : v6);
  return off;
}

static void sendError(const uint8_t* q, int qEnd, const Peer* cli, uint8_t rcode) {
  uint8_t tx[QUERY_MAX];
  int len = (qEnd > 0 && qEnd <= (int)sizeof(tx)) ? replyHeader(q, qEnd, tx, rcode, 0) : 0;
  if (!len) {
    // no usable question: header only
    memcpy(tx, q, 12);
    tx[2] = 0x80 | (q[2] & 0x79);             // QR, keep opcode + RD
    tx[3] = 0x80 | rcode;
    memset(tx + 4, 0, 8);
    len = 12;
  }
  sendClient(tx, len, cli);
}

static bool isLocalName(const char* host) {
  size_t n = strlen(host);
  if (strstr(host, "wpad") == host) return true;
  if (n >= 5 && !strcmp(host + n - 5, ".home")) return true;
  if (n >= 6 && !strcmp(host + n - 6, ".local")) return true;
  return false;
}

/************************ rebinding protection **************************/

static bool isPrivate4(const uint8_t* a) {
  return a[0] == 0 || a[0] == 10 || a[0] == 127 || (a[0] == 169 && a[1] == 254) ||
         (a[0] == 172 && (a[1] & 0xF0) == 16) || (a[0] == 192 && a[1] == 168);
}

static bool isPrivate6(const uint8_t* a) {
  static const uint8_t mapped[12] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF};
  bool lowZero = true;
  for (int i = 0; i < 15; i++) if (a[i]) { lowZero = false; break; }
  if (lowZero && a[15] <= 1) return true;                    // :: and ::1
  if ((a[0] & 0xFE) == 0xFC) return true;                    // fc00::/7 unique local
  if (a[0] == 0xFE && (a[1] & 0xC0) == 0x80) return true;    // fe80::/10 link local
  if (!memcmp(a, mapped, 12)) return isPrivate4(a + 12);     // ::ffff:a.b.c.d
  return false;
}

static bool rebindAllowed(const char* name) {
  // name equals or is a subdomain of an entry in rebindAllow
  size_t n = strlen(name);
  const char* e = rebindAllow;
  while (*e) {
    while (*e == ' ') e++;                                  // tolerate "a, b"
    const char* end = strchr(e, ',');
    size_t el = end ? (size_t)(end - e) : strlen(e);
    while (el && e[el - 1] == ' ') el--;
    if (el && el <= n && !strncasecmp(name + n - el, e, el) && (el == n || name[n - el - 1] == '.')) return true;
    if (!end) break;
    e = end + 1;
  }
  return false;
}

static bool hasPrivateAnswer(const uint8_t* r, int len, int qEnd) {
  int an = rd16(r + 6), off = qEnd, t;
  for (int i = 0; i < an; i++) {
    off = rrAt(r, off, len, &t);
    if (off < 0) return false;
    uint16_t type = rd16(r + t), rdl = rd16(r + t + 8);
    if (type == TYPE_A && rdl == 4 && isPrivate4(r + t + 10)) return true;
    if (type == TYPE_AAAA && rdl == 16 && isPrivate6(r + t + 10)) return true;
  }
  return false;
}

/************************ cache **************************/

static bool dnsCacheLogged = false;

void dnsCacheInit() {
  // called from appSetup() before the blocklist claims the remaining PSRAM
  if (!cache) cache = (CacheSlot*)ps_calloc(CACHE_SLOTS, sizeof(CacheSlot));
  if (!pending) pending = (Pending*)ps_calloc(MAX_PENDING, sizeof(Pending));
  if (!rxSlots) {
    rxSlots = (RxSlot*)ps_calloc(RXQ_LEN, sizeof(RxSlot));
    rxQueue = xQueueCreate(RXQ_LEN, sizeof(uint16_t));
    freeQueue = xQueueCreate(RXQ_LEN, sizeof(uint16_t));
    if (rxSlots && rxQueue && freeQueue) for (uint16_t i = 0; i < RXQ_LEN; i++) xQueueSend(freeQueue, &i, 0);
  }
  if (dnsCacheLogged) return;                 // log once
  dnsCacheLogged = true;
  if (cache) LOG_INF("DNS cache: %d entries (%s PSRAM)", CACHE_SLOTS, fmtSize(CACHE_SLOTS * sizeof(CacheSlot)));
  else LOG_WRN("DNS cache not allocated, running without cache");
}

static uint32_t replyTtl(const uint8_t* p, int len, int qEnd) {
  // TTL to cache a reply for (s), 0 = do not cache
  uint8_t rcode = p[3] & 0x0F;
  if ((p[2] & 0x02) || (rcode != 0 && rcode != 3)) return 0;   // truncated or error
  int an = rd16(p + 6), ns = rd16(p + 8), total = rrTotal(p), off = qEnd, t;
  uint32_t minTtl = UINT32_MAX;
  for (int i = 0; i < total; i++) {
    off = rrAt(p, off, len, &t);
    if (off < 0) return 0;
    uint16_t type = rd16(p + t);
    if (type == TYPE_OPT) {
      if (rd16(p + t + 8)) return 0;          // OPT carries options (e.g. cookies): client specific
      if (p[t + 4] || p[t + 5]) return 0;     // extended RCODE (eg BADVERS) / EDNS version != 0
      continue;
    }
    if (i < an + ns && rd32(p + t + 4) < minTtl) minTtl = rd32(p + t + 4);
  }
  bool negative = (rcode == 3 || an == 0);
  if (minTtl == UINT32_MAX) minTtl = NODATA_TTL;
  uint32_t cap = negative ? NEG_TTL_MAX : TTL_MAX;
  if (minTtl > cap) minTtl = cap;
  return (minTtl < TTL_MIN) ? 0 : minTtl;
}

static void capTtls(uint8_t* p, int len, int qEnd, uint32_t maxTtl) {
  int total = rrTotal(p), off = qEnd, t;
  for (int i = 0; i < total; i++) {
    off = rrAt(p, off, len, &t);
    if (off < 0) return;
    if (rd16(p + t) != TYPE_OPT && rd32(p + t + 4) > maxTtl) wr32(p + t + 4, maxTtl);
  }
}

static void ageTtls(uint8_t* p, int len, int qEnd, uint32_t elapsed) {
  int total = rrTotal(p), off = qEnd, t;
  for (int i = 0; i < total; i++) {
    off = rrAt(p, off, len, &t);
    if (off < 0) return;
    if (rd16(p + t) == TYPE_OPT) continue;    // OPT 'TTL' holds flags
    uint32_t ttl = rd32(p + t + 4);
    wr32(p + t + 4, ttl > elapsed ? ttl - elapsed : 0);
  }
}

static int cacheGet(uint32_t hash, const uint8_t* q, int qEnd, uint8_t* tx) {
  // copy a fresh cached reply into tx with the client's ID + question and aged TTLs, return length or 0
  if (!cache) return 0;
  uint32_t now = millis();
  CacheSlot* b = cache + (hash & (CACHE_SLOTS / CACHE_WAYS - 1)) * CACHE_WAYS;
  for (int w = 0; w < CACHE_WAYS; w++) {
    CacheSlot* s = b + w;
    if (!s->len || s->hash != hash) continue;
    if ((int32_t)(now - s->expiry) >= 0) { s->len = 0; continue; }
    if (!sameQuestion(s->data, s->qEnd, q, qEnd)) continue;
    memcpy(tx, s->data, s->len);
    memcpy(tx, q, 2);                         // client's transaction ID
    memcpy(tx + 12, q + 12, qEnd - 12);       // client's question (case as sent)
    ageTtls(tx, s->len, qEnd, (now - s->stored) / 1000);
    return s->len;
  }
  return 0;
}

static void cachePut(uint32_t hash, const uint8_t* r, int len, int qEnd) {
  if (!cache || len > CACHE_DATA) return;
  uint32_t ttl = replyTtl(r, len, qEnd);
  if (!ttl) return;
  uint32_t now = millis();
  CacheSlot* b = cache + (hash & (CACHE_SLOTS / CACHE_WAYS - 1)) * CACHE_WAYS;
  CacheSlot* victim = b;
  for (int w = 0; w < CACHE_WAYS; w++) {
    CacheSlot* s = b + w;
    if (s->len && s->hash == hash && sameQuestion(s->data, s->qEnd, r, qEnd)) { victim = s; break; } // refresh
    if (!s->len || (int32_t)(now - s->expiry) >= 0) { victim = s; continue; }                       // free / stale
    if (victim->len && (int32_t)(now - victim->expiry) < 0 && (int32_t)(s->expiry - victim->expiry) < 0) victim = s; // soonest to expire
  }
  memcpy(victim->data, r, len);
  victim->hash = hash;
  victim->len = len;
  victim->qEnd = qEnd;
  victim->stored = now;
  victim->expiry = now + ttl * 1000;
}

/************************ upstream **************************/

static bool serverAddr(int idx, uint32_t* addr) {
  const char* s = idx ? ST_ns2 : ST_ns1;
  IPAddress ip;
  if (!s[0] || !ip.fromString(s)) return false;
  *addr = (uint32_t)ip;
  return true;
}

static bool sendUpstream(Pending* p, int srv) {
  uint32_t addr;
  if (!serverAddr(srv, &addr)) {
    srv = 1 - srv;
    if (!serverAddr(srv, &addr)) return false;
  }
  Peer dst = {addr, DNS_DEFAULT_PORT};
  p->srv = srv;
  p->srvAddr = addr;
  p->tries++;
  p->deadline = millis() + UP_TIMEOUT_MS;
  udpSend(upPcb, p->query, p->qlen, &dst);
  return true;
}

static int otherServer(int srv) {
  uint32_t addr;
  return serverAddr(1 - srv, &addr) ? 1 - srv : srv;
}

static void failPending(Pending* p) {
  // no upstream answer: SERVFAIL to client
  wr16(p->query, p->cliId);
  sendError(p->query, p->qEnd, &p->cli, 2);
  p->used = false;
}

static void serverTimedOut(int srv) {
  statTimeouts++;
  if (srvTimeouts[srv] < 255) srvTimeouts[srv]++;
  bool hasAlt = otherServer(srv) != srv;
  if (srv == primarySrv && srvTimeouts[srv] >= SWAP_AFTER) {
    if (hasAlt) {
      primarySrv = 1 - srv;
      srvTimeouts[primarySrv] = 0;
      if (swapCount < 255) swapCount++;
      LOG_WRN("DNS upstream %s not responding, switching to %s", srv ? ST_ns2 : ST_ns1, primarySrv ? ST_ns2 : ST_ns1);
      if (swapCount >= 2) rebindUpstreamPcb();
    } else {
      rebindUpstreamPcb();
    }
  }
}

static void checkTimeouts() {
  uint32_t now = millis();
  for (int i = 0; i < MAX_PENDING; i++) {
    Pending* p = pending + i;
    if (!p->used || (int32_t)(now - p->deadline) < 0) continue;
    serverTimedOut(p->srv);
    if (p->tries >= UP_TRIES || !sendUpstream(p, otherServer(p->srv))) failPending(p);
  }
}

static uint16_t newUpId() {
  for (;;) {
    uint16_t id = (uint16_t)esp_random();
    bool clash = false;
    for (int i = 0; i < MAX_PENDING && !clash; i++) clash = pending[i].used && pending[i].upId == id;
    if (!clash) return id;
  }
}

static int trimAnswers(uint8_t* p, int len, int qEnd, int maxLen) {
  // keep as many whole answer records as fit, drop authority/additional, return new length or 0
  int an = rd16(p + 6), off = qEnd, keep = 0, end = qEnd, t;
  for (int i = 0; i < an; i++) {
    off = rrAt(p, off, len, &t);
    if (off < 0 || off > maxLen) break;
    end = off;
    keep++;
  }
  if (!keep) return 0;
  wr16(p + 6, keep);
  wr16(p + 8, 0);
  wr16(p + 10, 0);
  p[2] &= ~0x02;                              // clear TC
  return end;
}

static void handleUpstream(uint8_t* r, int len, const Peer* from) {
  if (len < 12 || !(r[2] & 0x80) || from->port != DNS_DEFAULT_PORT) return;
  uint16_t id = rd16(r);
  Pending* p = NULL;
  for (int i = 0; i < MAX_PENDING; i++) {
    if (pending[i].used && pending[i].upId == id) { p = pending + i; break; }
  }
  if (!p || from->ip != p->srvAddr) return;          // unknown or spoofed
  int qEnd = questionEnd(r, len);
  if (qEnd < 0 || !sameQuestion(r, qEnd, p->query, p->qEnd)) return;
  srvTimeouts[p->srv] = 0;
  swapCount = 0;

  uint8_t rcode = r[3] & 0x0F;
  if ((rcode == 2 || rcode == 5) && p->tries < UP_TRIES && otherServer(p->srv) != p->srv) {
    if (sendUpstream(p, otherServer(p->srv))) return;             // SERVFAIL/REFUSED: try other server
  }
  bool truncated = r[2] & 0x02;
  if (truncated && !(p->keyFlags & KF_EDNS) && !p->addedOpt && p->qlen + 11 <= QUERY_MAX) {
    // non-EDNS client: ask again with EDNS, then trim the full answer to 512 bytes
    uint8_t* q = p->query + p->qlen;
    q[0] = 0; wr16(q + 1, TYPE_OPT); wr16(q + 3, EDNS_MAX); wr32(q + 5, 0); wr16(q + 9, 0);
    p->qlen += 11;
    wr16(p->query + 10, rd16(p->query + 10) + 1);
    p->addedOpt = true;
    p->upId = newUpId();
    wr16(p->query, p->upId);
    p->tries = 0;
    if (sendUpstream(p, p->srv)) return;
    failPending(p);
    return;
  }
  if (p->addedOpt && len > PLAIN_MAX) {
    int trimmed = trimAnswers(r, len, qEnd, PLAIN_MAX);
    if (!trimmed) { failPending(p); return; }
    len = trimmed;
  } else if (p->addedOpt) {
    // strip our OPT: keep answer + authority only
    int an = rd16(r + 6), ns = rd16(r + 8), off = qEnd, t;
    for (int i = 0; i < an + ns && off >= 0; i++) off = rrAt(r, off, len, &t);
    if (off > 0) { len = off; wr16(r + 10, 0); }
  }
  if (rebindProtect && hasPrivateAnswer(r, len, qEnd)) {
    char name[MAX_HOSTNAME];
    if (parseDNSname(p->query, 12, name, sizeof(name), p->qlen) > 0 && !rebindAllowed(name)) {
      statRebind++;
      LOG_INF("DNS rebinding blocked: %s resolves to a private address", name);
      r[3] &= 0xF0;                                      // NOERROR, keep RA/AD/CD
      wr16(r + 6, 0); wr16(r + 8, 0); wr16(r + 10, 0);  // empty answer (cached as NODATA)
      len = qEnd;
    }
  }
  if (p->capTtl) capTtls(r, len, qEnd, PAUSE_TTL);   // not cached: blocked again when the pause ends
  else cachePut(p->hash, r, len, qEnd);
  wr16(r, p->cliId);
  memcpy(r + 12, p->query + 12, qEnd - 12);                       // client's question casing
  sendClient(r, len, &p->cli);
  p->used = false;
}

/************************ client queries **************************/

static void handleClient(uint8_t* q, int len, const Peer* cli) {
  if (len < 12 || (q[2] & 0x80)) return;                          // too short or not a query
  statQueries++;
  uint8_t opcode = (q[2] >> 3) & 0x0F;
  int qEnd = questionEnd(q, len);
  if (opcode != 0) { sendError(q, qEnd, cli, 4); return; }        // NOTIMP
  char domain[MAX_HOSTNAME];
  if (qEnd < 0 || parseDNSname(q, 12, domain, sizeof(domain), len) < 0) { sendError(q, -1, cli, 1); return; } // FORMERR
  for (char* c = domain; *c; c++) *c = (char)tolower((unsigned char)*c);
  uint16_t qtype = rd16(q + qEnd - 4);

  static const uint8_t zero[16] = {0};
  if (!strcmp(domain, "localhost")) {                             // RFC 6761
    static const uint8_t lo4[4] = {127, 0, 0, 1};
    static const uint8_t lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    int n = synthAddress(q, qEnd, qtype, txbuf, lo4, lo6);
    sendClient(txbuf, n, cli);
    return;
  }
  bool pausedHit = false;
  if (isDomainBlocked(domain, &pausedHit)) {
    LOG_VRB("Q '%s' type=%u -> blocked", domain, qtype);
    int n = synthAddress(q, qEnd, qtype, txbuf, zero, zero);
    sendClient(txbuf, n, cli);
    return;
  }
  if (isLocalName(domain)) { sendError(q, qEnd, cli, 3); return; } // local discovery names: NXDOMAIN

  // cache key flags; clamp advertised EDNS size so replies fit one unfragmented packet
  uint8_t flags = (q[3] & 0x10) ? KF_CD : 0;
  if (!(q[2] & 0x01)) flags |= KF_NORD;
  int opt = findOpt(q, len, qEnd);
  if (opt == -2) { sendError(q, qEnd, cli, 1); return; }
  if (opt >= 0) {
    flags |= KF_EDNS;
    if (rd16(q + opt + 6) & 0x8000) flags |= KF_DO;
    if (rd16(q + opt + 2) > EDNS_MAX) wr16(q + opt + 2, EDNS_MAX);
  }
  uint32_t hash = keyHash(q, qEnd, flags);
  int n = pausedHit ? 0 : cacheGet(hash, q, qEnd, txbuf);   // paused listed names: always fresh, short TTL
  if (n) {
    statHits++;
    LOG_VRB("Q '%s' type=%u -> cache", domain, qtype);
    sendClient(txbuf, n, cli);
    return;
  }

  uint16_t cliId = rd16(q);
  Pending* slot = NULL;
  for (int i = 0; i < MAX_PENDING; i++) {
    Pending* p = pending + i;
    if (!p->used) { if (!slot) slot = p; continue; }
    if (p->cliId == cliId && p->cli.ip == cli->ip && p->cli.port == cli->port) return; // retransmission
  }
  if (!slot || len > QUERY_MAX - 11) { sendError(q, qEnd, cli, 2); return; }  // overloaded / oversized: SERVFAIL

  memset(slot, 0, offsetof(Pending, query));
  memcpy(slot->query, q, len);
  slot->qlen = len;
  slot->qEnd = qEnd;
  slot->cliId = cliId;
  slot->cli = *cli;
  slot->hash = hash;
  slot->keyFlags = flags;
  slot->capTtl = pausedHit;
  slot->upId = newUpId();
  wr16(slot->query, slot->upId);
  slot->used = true;
  LOG_VRB("Q '%s' type=%u -> forward", domain, qtype);
  statForwarded++;
  if (!sendUpstream(slot, primarySrv)) failPending(slot);
}

/************************ task **************************/

static bool localClient(const ip_addr_t* addr) {
  // only answer clients in private / link-local / CGNAT ranges, so a forwarded or
  // exposed port 53 cannot be used as an open resolver (amplification) from the internet
  uint32_t ip = ip4_addr_get_u32(ip_2_ip4(addr));
  const uint8_t* a = (const uint8_t*)&ip;
  return isPrivate4(a) || (a[0] == 100 && (a[1] & 0xC0) == 64);
}

static void udpRecv(void* arg, struct udp_pcb* pcb, struct pbuf* p, const ip_addr_t* addr, u16_t port) {
  // lwIP thread: copy datagram into a free slot and hand it to dnsTask, never block
  uint16_t idx;
  if (IP_IS_V4(addr) && !arg && !localClient(addr)) statRefused++;
  else if (IP_IS_V4(addr) && p->tot_len <= MAX_PKT && xQueueReceive(freeQueue, &idx, 0) == pdTRUE) {
    RxSlot* s = rxSlots + idx;
    s->len = pbuf_copy_partial(p, s->data, p->tot_len, 0);
    s->fromUpstream = (arg != NULL);
    s->from.ip = ip4_addr_get_u32(ip_2_ip4(addr));
    s->from.port = port;
    xQueueSend(rxQueue, &idx, 0);
  } else statDropped++;
  pbuf_free(p);
}

static void dnsTask(void *parameter) {
  uint32_t lastSweep = millis();
  uint8_t burst = 0;
  for (;;) {
    uint16_t idx;
    if (xQueueReceive(rxQueue, &idx, pdMS_TO_TICKS(100)) == pdTRUE) {
      RxSlot* s = rxSlots + idx;
      if (s->fromUpstream) handleUpstream(s->data, s->len, &s->from);
      else handleClient(s->data, s->len, &s->from);
      xQueueSend(freeQueue, &idx, 0);
      // under a sustained flood let the idle task run, else the task watchdog
      // (idle tasks of both cores, 60 s) resets the device
      if (++burst >= 64) { burst = 0; vTaskDelay(1); }
    } else burst = 0;
    if (millis() - lastSweep >= 50) {
      lastSweep = millis();
      checkTimeouts();
    }
  }
}

void dnsStats() {
  uint32_t inFlight = 0;
  if (pending) for (int i = 0; i < MAX_PENDING; i++) if (pending[i].used) inFlight++;
  LOG_INF("DNS: %lu queries, %lu cache hits (%lu%%), %lu forwarded, %lu in flight, upstream %s",
          statQueries, statHits, statQueries ? statHits * 100 / statQueries : 0, statForwarded, inFlight,
          primarySrv ? ST_ns2 : ST_ns1);
  LOG_INF("DNS: %lu upstream timeouts, %lu dropped, %lu rebind blocked, %lu non-local refused", statTimeouts, statDropped, statRebind, statRefused);
}

static struct udp_pcb* udpOpen(uint16_t port, void* arg) {
  // call with the lwIP core lock held
  struct udp_pcb* pcb = udp_new_ip_type(IPADDR_TYPE_V4);
  if (!pcb) return NULL;
  if (udp_bind(pcb, IP4_ADDR_ANY, port) != ERR_OK) { udp_remove(pcb); return NULL; } // all interfaces
  udp_recv(pcb, udpRecv, arg);
  return pcb;
}

void prepDNS() {
  dnsCacheInit();                             // no-op if appSetup() already allocated
  if (!pending || !rxSlots || !rxQueue || !freeQueue) {
    snprintf(startupFailure, SF_LEN, STARTUP_FAIL "DNS buffers not allocated");
    LOG_WRN("%s", startupFailure);
    return;
  }
  LOCK_TCPIP_CORE();
  dnsPcb = udpOpen(DNS_DEFAULT_PORT, NULL);
  upPcb = udpOpen(0, (void*)1);               // ephemeral source port for upstream
  UNLOCK_TCPIP_CORE();
  if (!dnsPcb || !upPcb) {
    snprintf(startupFailure, SF_LEN, STARTUP_FAIL "DNS port 53 bind failed");
    LOG_WRN("%s", startupFailure);
    return;
  }
  //priority 6  above the web server (5) so UI activity cannot delay DNS,
  // still below the ETH (15), lwIP (18) and WiFi (23) tasks
  if (xTaskCreatePinnedToCore(dnsTask, "dnsTask", 6144, NULL, 6, NULL, 1) != pdPASS) {
    snprintf(startupFailure, SF_LEN, STARTUP_FAIL "DNS worker not started");
    LOG_WRN("%s", startupFailure);
    return;
  }
  LOG_INF("AdBlocker DNS Server started on %s:%d", formatIPstr(), DNS_DEFAULT_PORT);
}

/************************ synchronous resolver (web UI) **************************/

/* Query upstreams for 'qtype' (1=A, 28=AAAA) on a short-lived socket. Used by the web UI only,
 * so it never touches the forwarder's cache or sockets. */
static DnsResult queryUpstream(const char* host, uint16_t qtype, uint8_t* rdata, size_t rcap, size_t* rlen) {
  *rlen = 0;
  const uint8_t wantLen = (qtype == TYPE_AAAA) ? 16 : 4;
  for (int s = 0; s < 2; s++) {
    uint32_t addr;
    if (!serverAddr(s, &addr)) continue;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) break;
    struct timeval tv = {RESOLVE_TIMEOUT_MS / 1000, (RESOLVE_TIMEOUT_MS % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint16_t qid = (uint16_t)esp_random();
    uint8_t qbuf[280], rbuf[512];
    size_t pos = 12;
    wr16(qbuf, qid);
    qbuf[2] = 0x01; qbuf[3] = 0x00;            // RD=1
    wr16(qbuf + 4, 1);
    memset(qbuf + 6, 0, 6);
    const char* hp = host;
    bool ok = true;
    while (*hp) {
      const char* dot = strchr(hp, '.');
      size_t lbl = dot ? (size_t)(dot - hp) : strlen(hp);
      if (!lbl || lbl > 63 || pos + lbl + 6 > sizeof(qbuf)) { ok = false; break; } // label + root + type/class
      qbuf[pos++] = (uint8_t)lbl;
      memcpy(qbuf + pos, hp, lbl);
      pos += lbl;
      hp += lbl + (dot ? 1 : 0);
    }
    if (!ok) { close(fd); return DNS_SERVFAIL; }
    qbuf[pos++] = 0;
    wr16(qbuf + pos, qtype); pos += 2;
    wr16(qbuf + pos, 1); pos += 2;

    DnsResult res = DNS_SERVFAIL;
    bool haveAnswer = false;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(DNS_DEFAULT_PORT);
    dst.sin_addr.s_addr = addr;
    if (sendto(fd, qbuf, pos, 0, (struct sockaddr*)&dst, sizeof(dst)) == (ssize_t)pos) {
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t rxLen = recvfrom(fd, rbuf, sizeof(rbuf), 0, (struct sockaddr*)&from, &fl);
      if (rxLen >= 12 && rd16(rbuf) == qid && (rbuf[2] & 0x80)) {
        uint8_t rcode = rbuf[3] & 0x0F;
        int qEnd = questionEnd(rbuf, rxLen);
        if (rcode == 3) res = DNS_NXDOMAIN;
        else if (rcode == 0 && qEnd > 0) {
          int an = rd16(rbuf + 6), off = qEnd, t;
          for (int a = 0; a < an; a++) {
            off = rrAt(rbuf, off, rxLen, &t);
            if (off < 0) break;
            if (rd16(rbuf + t) == qtype && rd16(rbuf + t + 8) == wantLen && wantLen <= rcap) {
              memcpy(rdata, rbuf + t + 10, wantLen);
              *rlen = wantLen;
              res = DNS_RESOLVED;
              break;
            }
          }
          if (res != DNS_RESOLVED) res = DNS_NODATA;
        }
        haveAnswer = true;
      }
    }
    close(fd);
    if (haveAnswer) return res;
  }
  return DNS_SERVFAIL;
}

DnsResult resolveDomainStatus(const char* host, IPAddress& retIP) {
  retIP = IPAddress(0, 0, 0, 0);
  if (isLocalName(host)) return DNS_NXDOMAIN;
  uint8_t a4[4]; size_t rl = 0;
  DnsResult r = queryUpstream(host, TYPE_A, a4, sizeof(a4), &rl);
  if (r == DNS_RESOLVED && rl == 4) retIP = IPAddress(a4[0], a4[1], a4[2], a4[3]);
  return r;
}

bool resolveAAAA(const char* host, uint8_t out[16]) {
  if (isLocalName(host)) return false;
  size_t rl = 0;
  return queryUpstream(host, TYPE_AAAA, out, 16, &rl) == DNS_RESOLVED && rl == 16;
}

/* Legacy synchronous wrapper retained for checkDomain()'s "must resolve
 * before adding" validation. Returns 0.0.0.0 on anything but a clean hit. */
IPAddress resolveDomain(const char* host) {
  IPAddress ip;
  return resolveDomainStatus(host, ip) == DNS_RESOLVED ? ip : IPAddress(0, 0, 0, 0);
}
