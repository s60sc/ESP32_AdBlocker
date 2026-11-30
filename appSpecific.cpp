// AdBlocker specific functions
//
// dateno1 2026
// s60sc 2020, 2023, 2026

#include "appGlobals.h"
#include <algorithm>
#include "esp_rom_crc.h"
#include "webPages.h" // local change: built-in web pages (extras/embed_web.py)

static void useConfiguredDns();

const size_t prvtkey_len = 0;
const size_t cacert_len = 0;
const char* prvtkey_pem = "";
const char* cacert_pem = "";

static size_t maxDomains; // for reserving ptrs memory
static size_t minMemory; // min free memory after vector populated
static const uint16_t maxLineLen = 1024; // max length of line processed in downloaded blocklists
static uint8_t maxDomLen; // max length of domain name in blocklist
static char fileURL[IN_FILE_NAME_LEN] = {0};
static char fileURL2[IN_FILE_NAME_LEN] = {0}; // local change: optional extra blocklists, merged
static char fileURL3[IN_FILE_NAME_LEN] = {0};
static volatile bool pauseOn = false;          // local change: timed pause of blocking
static uint32_t pauseUntilMs = 0;
static bool pauseShown = false;                // pauseLeft status text shows a pause
// local change: downloads run in statusCheckTask via doAppPing(), never in setup() and never by
// restarting the device, so DNS is served from the first seconds of a boot and during a Reload
static volatile bool reloadRequested = false;  // user pressed Reload
static bool downloadPending = false;           // boot / retry download still to do
static uint32_t retryAtMs = 0;                 // earliest retry after a failed download
static time_t lastLoadEpoch = 0;               // when the active list was downloaded (0 = unknown)
static uint8_t listNum = 0, listTotal = 0;     // progress "1/2 45%" with extra lists
static uint8_t truncatedList = 0;              // list that hit the memory / domain limit (shown in progress)
static uint32_t parsedDomains = 0;             // domains found in the current download
#define MIN_LIST_DOMAINS 10                    // fewer = not a blocklist (error / captive page)
static char progText[32] = "";
static void setProg(const char* s) {
  strlcpy(progText, s, sizeof(progText));
  updateConfigVect("loadProg", s);
}
// local change: last few blocked names for the web page ("what broke this site?")
#define RECENT_MAX 10
static char recentName[RECENT_MAX][64];
static time_t recentTime[RECENT_MAX];
static uint8_t recentHead = 0;

bool blockingPaused() {
  // cheap check for dnsTask; expiry is reported by doAppPing()
  if (pauseOn && (int32_t)(millis() - pauseUntilMs) >= 0) pauseOn = false;
  return pauseOn;
}
static char fmtStorageSize[FILE_NAME_LEN];

static int timeoutVal = 10000; // 10 secs on download stream data being available
static size_t blocklistSize = 0;
static uint8_t domainLine[maxLineLen];
static uint32_t blockCnt = 0, allowCnt = 0, itemsLoaded = 0, pendingItems = 0, duplicates = 0;
static bool stopLoad = false;
static bool downloading = false;
static bool adBlockOn = true; // whether app is set to block or not by user
static bool useSnap = false; // whether flash is used to store snapshot
static volatile bool blocklistReady = false; // false while rebuilding/sorting ptrs[]
static SemaphoreHandle_t blMutex = NULL;
static char lastBlockedDomain[IN_FILE_NAME_LEN] = {0};
size_t storageSize;
uint32_t* ptrs; // ordered pointers to domain names
char* storage; // linear domain name storage
static uint32_t lastLoadMs = 0; // millis() of last successful blocklist download
static char lastActionResult[160] = "";

static inline void blLock() {
  if (blMutex) xSemaphoreTake(blMutex, portMAX_DELAY);
}
static inline void blUnlock() {
  if (blMutex) xSemaphoreGive(blMutex);
}

/* Custom CA cache - kept for process lifetime, lives in PSRAM when
 * possible so even a multi-KB CA.pem never squeezes internal SRAM. */
static char*  g_caBuf = nullptr;  // NUL-terminated PEM text
static size_t g_caLen = 0;
static bool   g_caTried = false;  // load-once flag

static uint32_t binarySearch(const char* searchStr, bool doUpdate) {
  // binary split search
  // for an update, return 0 if found (duplicate) else return ptr
  // for a check, return ptr if found else return 0
  int first = 0, ptr = 0;
  int last = itemsLoaded - 1;
  while (first <= last) {
    ptr = (first + last) / 2;
    int diff = strcmp(storage + ptrs[ptr], searchStr);
    if (diff < 0) first = ptr + 1;
    else if (diff > 0) last = ptr - 1;
    else return doUpdate ? 0 : ptr; // found (diff = 0)
  }
  // not found
  return doUpdate ? ptr : 0;
}

static size_t formatDomain(char* domName) {
  // format input domain name by removing whitespace, www. prefix and converting to lowercase
  trim(domName);
  toCase(domName);
  size_t domLen = strlen(domName);
  int wwwOffset = (strncmp(domName, "www.", 4) == 0) ? 4 : 0;  // remove any leading "www."
  memmove(domName, domName + wwwOffset,  domLen + 1 - wwwOffset);
  return domLen - wwwOffset;
}

/* local change: an entry blocks the name and all its subdomains, as "||name^" does in the adblock
 * lists of Pi-hole and AdGuard Home. Most current lists (Hagezi, OISD, AdGuard) are written that
 * way: they list doubleclick.net, not every host below it. Entries "@name" are exceptions (a list's
 * "@@||name^" rules and the user's Unblock); they sort together, between digits and letters. */
static uint32_t allowEntries = 0;              // number of "@" entries in [0, itemsLoaded)

static uint32_t lowerBound(const char* s) {
  uint32_t first = 0, last = itemsLoaded;
  while (first < last) {
    uint32_t mid = (first + last) / 2;
    if (strcmp(storage + ptrs[mid], s) < 0) first = mid + 1;
    else last = mid;
  }
  return first;
}

static void countExceptions() {
  // caller holds blLock or is the only writer
  allowEntries = itemsLoaded ? lowerBound("A") - lowerBound("@") : 0;
}

static bool validDomain(const char* d) {
  // a host name after formatDomain(): letters, digits, '-', '_' and dots, at least one dot, no
  // empty label, not an IP address. Rejects adblock patterns (*), paths and other rule syntax,
  // which were stored before as names that never match anything
  bool dot = false, alpha = false;
  if (!*d || *d == '.') return false;
  for (const char* p = d; *p; p++) {
    char c = *p;
    if (c == '.') {
      if (p[1] == '.' || p[1] == 0) return false;
      dot = true;
    } else if ((c >= 'a' && c <= 'z') || c == '-' || c == '_') alpha = true;
    else if (c < '0' || c > '9') return false;
  }
  return dot && alpha;
}

static int8_t matchDomain(const char* name, char* rule = nullptr, size_t ruleLen = 0) {
  // check the name, then each parent down to (not including) the top-level domain; the most
  // specific entry decides. Returns 1 blocked, -1 allowed by an exception, 0 not listed.
  // rule receives the matching entry, without "@". Caller holds blLock.
  char buf[IN_FILE_NAME_LEN + 1];
  size_t n = strlen(name);
  if (n == 0 || n >= IN_FILE_NAME_LEN) return 0;
  buf[0] = '@';
  memcpy(buf + 1, name, n + 1);
  char* level = buf + 1;
  while (true) {
    int8_t res = 0;
    if (allowEntries) {
      char save = level[-1];                     // '.' before this level (or the '@' at buf[0])
      level[-1] = '@';
      if (binarySearch(level - 1, false)) res = -1;
      level[-1] = save;
    }
    if (!res && binarySearch(level, false)) res = 1;
    if (res) {
      if (rule) strlcpy(rule, level, ruleLen);
      return res;
    }
    char* dot = strchr(level, '.');
    if (!dot || !strchr(dot + 1, '.')) return 0; // next level would be the TLD alone
    level = dot + 1;
  }
}

static void removeDomainAt(uint32_t idx) {
  // local change: remove a sorted entry (caller holds blLock). Deleting used to blank the name in
  // place, which left "" inside the sorted table and made binary search miss neighbouring domains.
  if (idx < 2 || idx >= itemsLoaded) return;   // 0 and 1 are the "!" and "#" sentinels
  if (storage[ptrs[idx]] == '@' && allowEntries) allowEntries--;
  memmove(&ptrs[idx], &ptrs[idx + 1], (itemsLoaded - idx) * sizeof(uint32_t)); // incl. trailing sentinel
  itemsLoaded--;
  pendingItems = itemsLoaded;
  lastBlockedDomain[0] = 0;
}

static void noteRecent(const char* name) {
  blLock();
  uint8_t last = (recentHead + RECENT_MAX - 1) % RECENT_MAX;
  if (strcmp(recentName[last], name)) {
    strlcpy(recentName[recentHead], name, sizeof(recentName[0]));
    recentTime[recentHead] = time(NULL);
    recentHead = (recentHead + 1) % RECENT_MAX;
  }
  blUnlock();
}

static void addDomain(uint32_t ptr, const char* domainStr, size_t domLen) {
  // domain names stored linearly in 'storage' in order received
  // pointer to each domain stored in 'ptrs' sorted alphabetically by corresponding domain
  // the number of unique domains may be lower than the source file which may have
  // entries of the form www .vinted-pl-id002c.celebx.top and vinted-pl-id002c.celebx.top
  // which are treated in this app as a single entry as the www is ignored

  // central capacity guard - protects storage and ptrs[] bounds for ALL callers
  if (blocklistSize + domLen + 1 > storageSize || itemsLoaded >= maxDomains) {
    LOG_VRB("Ignored '%s', blocklist storage/limit reached", domainStr);
    return;
  }
  // check what is already at location
  int diff = strcmp(storage + ptrs[ptr], domainStr);
  // append domain name to storage
  memcpy(storage + blocklistSize, domainStr, domLen);
  storage[blocklistSize + domLen] = 0;
  // make space for new domain pointer at identified location by shifting following locations
  if (diff < 0) ptr++; // to insert after
  memmove(&ptrs[ptr + 1], &ptrs[ptr], (itemsLoaded - ptr) * sizeof(uint32_t));
  
  // insert new domain pointer
  ptrs[ptr] = blocklistSize; // points to latest domain name in 'storage'
  blocklistSize += domLen + 1; // add terminator
  itemsLoaded++;
  ptrs[itemsLoaded] = blocklistSize;
  pendingItems = itemsLoaded;
  if (domainStr[0] == '@') allowEntries++;
  lastBlockedDomain[0] = 0; // a new exception can unblock the cached name
}

/* Bulk load: downloaded domains are appended unsorted after the sorted prefix [0, itemsLoaded),
 * then sorted, deduplicated, and compacted in finalizeBlocklist().
 * DNS lookups only search [0, itemsLoaded) while downloading, and pause cleanly via
 * blMutex/blocklistReady during finalizeBlocklist(). */

static bool appendDomain(const char* domainStr, size_t domLen) {
  // cheap check for the common case of consecutive duplicates (eg "www.x" then "x")
  if (pendingItems > itemsLoaded && !strcmp(storage + ptrs[pendingItems - 1], domainStr)) {
    duplicates++;
    return true;
  }
  if (blocklistSize + domLen + 1 > storageSize || pendingItems >= maxDomains) {
    LOG_VRB("Ignored '%s', blocklist storage/limit reached", domainStr);
    return false;
  }
  memcpy(storage + blocklistSize, domainStr, domLen);
  storage[blocklistSize + domLen] = 0;
  ptrs[pendingItems++] = blocklistSize;
  blocklistSize += domLen + 1;
  return true;
}

static uint32_t cmpCount = 0;
static bool domainLess(uint32_t a, uint32_t b) {
  // yield occasionally so a long sort in PSRAM cannot starve other tasks or trip the watchdog
  if ((++cmpCount & 0x3FFF) == 0) vTaskDelay(1);
  return strcmp(storage + a, storage + b) < 0;
}

static void finalizeBlocklist(bool forSpace = false) {
  // Sort pointer table in O(N log N), drop duplicates & empty (deleted) entries, and compact storage
  // local change: compaction (offset sort + move + second name sort, seconds of unfiltered DNS) only
  // when space is needed or more than 1/8 of the arena is wasted by dropped duplicates
  uint32_t n = pendingItems;
  if (n <= itemsLoaded) {
    blLock();
    ptrs[itemsLoaded] = blocklistSize;
    blocklistReady = true;
    blUnlock();
    return;
  }
  uint32_t t0 = millis();

  // Pause DNS lookups while ptrs[] and storage[] are reordered and compacted
  blLock();
  blocklistReady = false;
  lastBlockedDomain[0] = 0;
  blUnlock();

  std::sort(ptrs, ptrs + n, domainLess);

  // Deduplicate in place and drop empty (deleted) entries
  uint32_t u = 0;
  for (uint32_t i = 0; i < n; i++) {
    const char* cur = storage + ptrs[i];
    if (!*cur) continue;
    if (u > 0 && !strcmp(cur, storage + ptrs[u - 1])) {
      duplicates++;
    } else {
      ptrs[u++] = ptrs[i];
    }
    if ((i & 0xFFF) == 0) vTaskDelay(1);
  }

  size_t live = 0;
  for (uint32_t i = 0; i < u; i++) live += strlen(storage + ptrs[i]) + 1;
  if (forSpace || (blocklistSize - live) * 8 > storageSize) {
    // Compact storage: walk live names in storage order and slide each down over gaps
    vTaskDelay(1);
    std::sort(ptrs, ptrs + u);
    size_t w = 0;
    for (uint32_t i = 0; i < u; i++) {
      size_t len = strlen(storage + ptrs[i]) + 1;
      if (ptrs[i] != w) memmove(storage + w, storage + ptrs[i], len);
      ptrs[i] = w;
      w += len;
      if ((i & 0xFFF) == 0) vTaskDelay(1);
    }
    if (blocklistSize > w) memset(storage + w, 0, blocklistSize - w); // addDomain() relies on zeroed free space
    blocklistSize = w;
    std::sort(ptrs, ptrs + u, domainLess); // back into alphabetical order for binary search
  }
  ptrs[u] = blocklistSize; // trailing sentinel
  vTaskDelay(1);

  blLock();
  pendingItems = u;
  itemsLoaded = u;
  countExceptions();
  lastBlockedDomain[0] = 0;
  blocklistReady = true;
  blUnlock();
  LOG_INF("Sorted & compacted %lu domains in %lums", (unsigned long)(u > 2 ? u - 2 : 0), (unsigned long)(millis() - t0));
}

static bool updateCustomFile(char* domainName, bool doDelete) {
  // user supplied domain to add to or delete from blocklist
  File file = STORAGE.open(CUSTOM_FILE_PATH, FILE_APPEND);
  if (file) {
    if (doDelete) file.print("#"); // mark as deleted
    file.println(domainName);
    file.close();
    return true;
  } else LOG_ERR("Failed to open %s", CUSTOM_FILE_PATH);
  return false;
}

bool isDomainBlocked(const char* domainName, bool* pausedHit) {
  if (pausedHit) *pausedHit = false;
  // normalize: strip trailing root dot, force lowercase, strip leading "www."
  // (matches formatDomain() used when populating the blocklist)
  char normName[IN_FILE_NAME_LEN];
  size_t n = strlen(domainName);
  if (n == 0 || n >= IN_FILE_NAME_LEN) return false;

  if (domainName[n - 1] == '.') n--; // tolerate "example.com."
  for (size_t i = 0; i < n; i++)
    normName[i] = (char)tolower((unsigned char)domainName[i]);
  normName[n] = 0;

  // RFC 6761: localhost is always loopback, never blocklisted
  if (!strcmp(normName, "localhost")) {
    ++allowCnt;
    LOG_VRB("%s -> loopback (fixed)", normName);
    return false;
  }

  // Strip leading "www." so "www.ads.example" matches stored "ads.example"
  const char* lookupName = (strncmp(normName, "www.", 4) == 0) ? normName + 4 : normName;

  bool blocked = false;
  if (adBlockOn) {
    uint64_t usElapsed = micros();
    blLock();
    if (blocklistReady && itemsLoaded > 2) {
      // check if received domain name same as previous blocked domain to skip search
      blocked = (lastBlockedDomain[0] && !strcmp(lookupName, lastBlockedDomain))
                ? true
                : matchDomain(lookupName) > 0; // local change: parents count too, see matchDomain()
      if (blocked) strlcpy(lastBlockedDomain, lookupName, sizeof(lastBlockedDomain));
    }
    blUnlock();
    if (blocked && blockingPaused()) {
      // listed but blocking is paused: let it through, caller shortens the TTL
      blocked = false;
      if (pausedHit) *pausedHit = true;
    }
    if (blocked) noteRecent(lookupName);

    // Mitigate stat overcounting:
    // 1. Skip reverse-DNS PTR lookups (*.in-addr.arpa / *.ip6.arpa) which are not real domain visits.
    // 2. Deduplicate back-to-back queries for the same domain within 1s (e.g. simultaneous IPv4 A + IPv6 AAAA).
    const size_t normLen = strlen(normName);
    const bool isPtrLookup = (normLen > 13 && !strcmp(normName + normLen - 13, ".in-addr.arpa")) ||
                             (normLen > 9 && !strcmp(normName + normLen - 9, ".ip6.arpa"));
    if (!isPtrLookup) {
      static char lastCountedDomain[IN_FILE_NAME_LEN] = "";
      static uint32_t lastCountedMs = 0;
      uint32_t nowMs = millis();
      if (strcmp(lookupName, lastCountedDomain) != 0 || (nowMs - lastCountedMs) > 1000) {
        blocked ? ++blockCnt : ++allowCnt;
        strlcpy(lastCountedDomain, lookupName, sizeof(lastCountedDomain));
        lastCountedMs = nowMs;
      }
    }

    uint64_t checkTime = micros() - usElapsed;
    LOG_VRB("Check %s %s in %lluus", normName, (blocked) ? "*Blocked*" : "Allowed", checkTime);
  }
  return blocked;
}

DnsResult checkBlocklist(const char* domainName, IPAddress& retIP) {
  // legacy wrapper: check blocklist, else query upstream A forwarder
  char normName[IN_FILE_NAME_LEN];
  size_t n = strlen(domainName);
  if (n == 0 || n >= IN_FILE_NAME_LEN) {
    retIP = IPAddress(0, 0, 0, 0);
    return DNS_SERVFAIL;
  }
  if (domainName[n - 1] == '.') n--;
  for (size_t i = 0; i < n; i++)
    normName[i] = (char)tolower((unsigned char)domainName[i]);
  normName[n] = 0;

  if (!strcmp(normName, "localhost")) {
    retIP = IPAddress(127, 0, 0, 1);
    ++allowCnt;
    return DNS_RESOLVED;
  }
  if (isDomainBlocked(normName)) {
    retIP = IPAddress(0, 0, 0, 0);
    return DNS_BLOCKED;
  }
  return resolveDomainStatus(normName, retIP);
}

#define ACTION_RESULT(fmt, ...) do { snprintf(lastActionResult, sizeof(lastActionResult), fmt, ##__VA_ARGS__); LOG_INF(fmt, ##__VA_ARGS__); } while (0) // local change: INF not ALT, reply already shows the alert

// local change: block / unblock with the smallest change, shared by the web page and loadCustom().
// Unblocking deletes the name's own entry and, if a parent entry still blocks it, adds the
// exception "@name". Blocking removes that exception and adds an entry if still not blocked.
// Caller holds blLock. Return true if the list changed.
static bool unblockName(const char* name) {
  bool changed = false;
  if (uint32_t idx = binarySearch(name, false)) {
    removeDomainAt(idx);
    changed = true;
  }
  if (matchDomain(name) > 0) {
    char ex[IN_FILE_NAME_LEN + 1];
    snprintf(ex, sizeof(ex), "@%s", name);
    if (uint32_t at = binarySearch(ex, true)) {
      addDomain(at, ex, strlen(ex));
      changed = true;
    }
  }
  return changed;
}

static bool blockName(const char* name) {
  bool changed = false;
  char ex[IN_FILE_NAME_LEN + 1];
  snprintf(ex, sizeof(ex), "@%s", name);
  if (uint32_t idx = binarySearch(ex, false)) {
    removeDomainAt(idx);
    changed = true;
  }
  if (matchDomain(name) <= 0) {
    if (uint32_t at = binarySearch(name, true)) {
      addDomain(at, name, strlen(name));
      changed = true;
    }
  }
  return changed;
}

static void checkDomain(const char* inName, bool doUpdate, bool doDelete) {
  // check, block (doUpdate) or unblock (doDelete) a user supplied domain name
  char domName[IN_FILE_NAME_LEN];
  strlcpy(domName, inName, sizeof(domName));
  size_t domLen = formatDomain(domName);
  if (domLen && domName[domLen - 1] == '.') domName[--domLen] = 0;
  if (!domLen) {
    ACTION_RESULT("No domain name entered");
    return;
  }
  if (domLen + 1 >= maxDomLen) {
    ACTION_RESULT("Domain name %s is too long to process", domName);
    return;
  }
  if (!validDomain(domName)) {
    ACTION_RESULT("%s is not a valid domain name", domName);
    return;
  }
  if (!blocklistReady || ((doUpdate || doDelete) && downloading)) {
    ACTION_RESULT("Blocklist reload in progress, try again shortly");
    return;
  }

  char rule[IN_FILE_NAME_LEN] = "";
  blLock();
  int8_t m = matchDomain(domName, rule, sizeof(rule));
  blUnlock();
  bool viaParent = strcmp(rule, domName) != 0;

  if (!doUpdate && !doDelete) {
    // check only
    if (m > 0 && viaParent) ACTION_RESULT("Domain name %s IS blocked, by blocklist entry %s", domName, rule);
    else if (m > 0) ACTION_RESULT("Domain name %s IS in blocklist", domName);
    else if (m < 0 && viaParent) ACTION_RESULT("Domain name %s NOT blocked, %s is allowed (exception)", domName, rule);
    else if (m < 0) ACTION_RESULT("Domain name %s NOT blocked, allowed (exception)", domName);
    else ACTION_RESULT("Domain name %s NOT in blocklist", domName);
    return;
  }

  if (doUpdate && m > 0) {
    if (viaParent) ACTION_RESULT("Domain name %s NOT added, already blocked by %s", domName, rule);
    else ACTION_RESULT("Domain name %s NOT added to blocklist as duplicate", domName);
    return;
  }
  if (doDelete && m <= 0) {
    ACTION_RESULT("Domain name %s NOT unblocked as not blocked", domName);
    return;
  }
  // a name the user unblocked before is blocked again without the typo check below;
  // otherwise resolve first (outside the lock, it is network I/O)
  if (doUpdate && !(m < 0 && !viaParent) && resolveDomain(domName) == IPAddress(0, 0, 0, 0)) {
    ACTION_RESULT("Domain name %s NOT added to blocklist as not resolved", domName);
    return;
  }

  bool done = false, reloading = false;
  blLock();
  if (blocklistReady && !downloading) {
    if (doUpdate) blockName(domName);
    else unblockName(domName);
    int8_t now = matchDomain(domName);
    done = doUpdate ? now > 0 : now <= 0;
  } else reloading = true;
  blUnlock();

  if (reloading) ACTION_RESULT("Blocklist reload in progress, try again shortly");
  else if (!done) ACTION_RESULT("Domain name %s NOT changed, blocklist storage is full", domName);
  else if (!updateCustomFile(domName, doDelete)) ACTION_RESULT("Domain name %s changed but NOT saved", domName);
  else if (doUpdate) ACTION_RESULT("Domain name %s IS added to blocklist", domName);
  else if (viaParent) ACTION_RESULT("Domain name %s IS unblocked (was blocked by %s)", domName, rule);
  else ACTION_RESULT("Domain name %s IS unblocked", domName);
}

static void extractBlocklist() {
  // extract domain names from downloaded blocklist file
  // local change: besides hosts ("0.0.0.0 name") and adblock ("||name^") lines, also plain domain
  // lists ("name" or "*.name", e.g. Firebog, Hagezi wildcard) and adblock exceptions ("@@||name^").
  // Adblock rules with options other than $important (eg $badfilter, which cancels a rule), with
  // wildcards or with paths mean something else than "block this name" and are skipped.
  char* line = (char*)domainLine;
  line += strspn(line, " \t");
  line[strcspn(line, "\r")] = 0;
  char* name = NULL;
  bool except = false;

  if (strncmp(line, "127.0.0.1", 9) == 0 || strncmp(line, "0.0.0.0", 7) == 0) {
    name = line + strcspn(line, " \t");          // skip the address
    name += strspn(name, " \t");
    name[strcspn(name, " \t#")] = 0;             // first name only, no trailing comment
  } else {
    if (strncmp(line, "@@", 2) == 0) {
      except = true;
      line += 2;
    }
    if (strncmp(line, "||", 2) == 0) {
      name = line + 2;
      char* end = strchr(name, '^');
      if (!end) return;                          // no separator: path or pattern rule
      *end++ = 0;
      if (*end == '|') end++;
      end[strcspn(end, " \t")] = 0;
      if (*end && strcmp(end, "$important")) {
        if (except || strcmp(end, "$badfilter")) return;
        except = true;                           // $badfilter cancels "||name^": same as an exception
      }
    } else if (except) return;
    else {
      if (strncmp(line, "*.", 2) == 0) line += 2; // wildcard list format, same meaning here
      line[strcspn(line, " \t#")] = 0;
      name = line;                               // comments and headers fail validDomain()
    }
  }

  size_t domLen = formatDomain(name);
  if (domLen && name[domLen - 1] == '.') name[--domLen] = 0;
  if (!domLen || domLen + except >= maxDomLen || !validDomain(name)) return; // also drops localhost / local
  if (!strcmp(name, "localhost.localdomain")) return;    // hosts file header
  if (except) {
    *--name = '@';                               // room: name started after "@@||"
    domLen++;
  }
  parsedDomains++;
  appendDomain(name, domLen); // capacity is checked by the download loop
}

static bool loadCustomCAs() {
  if (g_caTried) return g_caLen > 0;   // cached verdict
  g_caTried = true;
  File f = STORAGE.open(CA_PEM_PATH, FILE_READ);
  if (!f) { LOG_INF("No %s - IDF bundle only", CA_PEM_PATH); return false; }
  size_t sz = f.size();
  if (sz == 0 || sz > CA_PEM_MAX) {    // reject empty / absurd sizes
    LOG_WRN("%s skipped (size %u)", CA_PEM_PATH, (unsigned)sz);
    f.close(); return false;
  }
  /* PSRAM first; SRAM only as tiny-file fallback */
  char* buf = (char*)ps_malloc(sz + 1);
  bool inPsram = true;
  if (!buf) { buf = (char*)malloc(sz + 1); inPsram = false; }
  if (!buf) { f.close(); return false; }
  size_t rd = f.readBytes(buf, sz);
  f.close();
  buf[rd] = 0;                          // setCACert expects C string
  g_caBuf = buf; g_caLen = rd;
  LOG_INF("CA store ready: %u bytes in %s", (unsigned)rd, inPsram ? "PSRAM" : "SRAM");
  return true;
}

static bool downloadOne(const char* url) {
  // download one blocklist file and append it to the list (local change: was fixed to fileURL)
  bool res = false;
  char host[64] = GITHUB_HOST;                  // reachability precheck against the URL's own host
  const char* h = strstr(url, "://");
  if (h) {
    h += 3;
    size_t hl = strcspn(h, "/:?");
    if (hl > 0 && hl < sizeof(host)) { memcpy(host, h, hl); host[hl] = 0; }
  }

  // try own obtained certificate first if available,
  // then try IDF Certificate Bundle
  // if both fail and user has allowed certificate checks to be skipped
  // then try connecting without certificate check (MITM risk)
  NetworkClientSecure wclient;
  if (loadCustomCAs()) {
    LOG_INF("Try own obtained certificate");
    res = remoteServerConnect(wclient, host, HTTPS_PORT, g_caBuf, BLOCKLIST);
  } 
  if (!res) {
    LOG_INF("Try IDF Certificate Bundle");
    res = remoteServerConnect(wclient, host, HTTPS_PORT, BLOCKLIST);
  }

  if (res) {
    res = false; // only true once HTTP download actually succeeds
    HTTPClient https;
    size_t downloadSize = 0;
    char progStr[24];
    parsedDomains = 0;

    if (https.begin(wclient, url)) {
      downloading = true;
      // local change: follow redirects (a 301 body used to be parsed as an empty list), and HTTP/1.0
      // so the server sends plain content and closes, instead of chunked framing parsed as data
      https.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
      https.useHTTP10(true);
      LOG_INF("Downloading %s\n", url);
      int httpCode = https.GET();
      if (httpCode > 0) {
        uint32_t loadTime = millis();
        if (httpCode == HTTP_CODE_OK) {
          // file available for download
          // get length of content (is -1 when Server sends no Content-Length header)
          int left = https.getSize();
          if (left > 0) LOG_INF("File size: %s", fmtSize(left));
          else LOG_WRN("File size unknown");
          LOG_INF("%s memory available for download", fmtStorageSize);
          if (left > (int)storageSize) LOG_WRN("File is larger than memory, may get truncated");
          NetworkClient* stream = https.getStreamPtr(); // stream data to client
          uint32_t lastRead = millis();
          size_t lineCnt = 0;

          // Read in 4KB chunks instead of byte-by-byte readBytesUntil() TLS calls;
          // allocate temporarily in PSRAM/heap (with small stack fallback) to avoid permanent internal SRAM use.
          size_t rxBufSize = CHUNKSIZE;
          uint8_t* rxBuf = (uint8_t*)ps_malloc(rxBufSize);
          if (!rxBuf) rxBuf = (uint8_t*)malloc(rxBufSize);
          uint8_t fallbackBuf[256];
          bool freeRxBuf = (rxBuf != NULL);
          if (!rxBuf) {
            rxBuf = fallbackBuf;
            rxBufSize = sizeof(fallbackBuf);
          }

          size_t lineLen = 0;
          bool full = false;
          bool timedOut = false;
          size_t savedBlSize = blocklistSize;
          pendingItems = itemsLoaded; // append after the existing sorted prefix [0, itemsLoaded)

          // Returns false if storage / domain limit is still reached even after sorting out duplicates
          auto processLine = [&]() -> bool {
            domainLine[lineLen] = 0;
            lineLen = 0;
            extractBlocklist();
            if (pendingItems >= maxDomains || storageSize - blocklistSize < maxLineLen) {
              // deduplicate to make room; compact the name storage only when that is what ran out
              finalizeBlocklist(storageSize - blocklistSize < maxLineLen);
              savedBlSize = blocklistSize;
              // local change: carry on only if that freed at least 1% of the limit and 64 KB, else
              // every few new names cost another full re-sort (seconds of unfiltered DNS each time)
              if (maxDomains - pendingItems < maxDomains / 100) {
                LOG_ALT("Blocklist truncated as domain limit reached %u", maxDomains);
                return false;
              }
              if (storageSize - blocklistSize < 64 * 1024) {
                LOG_ALT("Blocklist truncated, memory full");
                return false;
              }
            }
            if (++lineCnt % 1000 == 0) {
              // show progress, with the list number when extra lists are configured
              char numStr[8] = "";
              if (listTotal > 1) snprintf(numStr, sizeof(numStr), "%u/%u ", listNum, listTotal);
              if (left > 0) {
                float loadProg = (float)(downloadSize * 100.0 / (downloadSize + left));
                snprintf(progStr, sizeof(progStr), "%s%0.1f%%", numStr, loadProg);
              } else snprintf(progStr, sizeof(progStr), "%s%s", numStr, fmtSize(downloadSize)); // size unknown
              setProg(progStr);
            }
            return true;
          };

          while (!full && (https.connected() || stream->available()) && (left > 0 || left == -1)) {
            if (stopLoad) break;
            int avail = stream->available();
            if (avail > 0) {
              size_t toRead = (size_t)avail;
              if (toRead > rxBufSize) toRead = rxBufSize;
              if (left > 0 && toRead > (size_t)left) toRead = (size_t)left;
              int got = stream->read(rxBuf, toRead);
              if (got <= 0) continue;
              downloadSize += got;
              if (left > 0) left = (got >= left) ? 0 : left - got;
              for (int i = 0; i < got && !full; i++) {
                uint8_t c = rxBuf[i];
                if (c == '\n') full = !processLine();
                else if (lineLen < maxLineLen - 1) domainLine[lineLen++] = c; // overlong lines truncated cleanly
              }
              lastRead = millis();
            } else if (millis() - lastRead > timeoutVal) {
              // timed out on read
              if (left > 0) LOG_WRN("Timeout on download, %s unread", fmtSize(left));
              else LOG_WRN("Timeout on download after %s", fmtSize(downloadSize));
              timedOut = true;
              break;
            } else delay(1); // nothing buffered yet, don't busy-spin
          }
          if (freeRxBuf) free(rxBuf);

          // A cut-off download (eg Wi-Fi drop or timeout) must not count as success,
          // otherwise a partial list replaces the active list and overwrites the flash snapshot.
          // local change: a user Stop and a "list" without entries (error / captive page) fail too
          if (!full && !stopLoad && lineLen) processLine(); // last line without trailing newline
          bool tooFew = !full && parsedDomains < MIN_LIST_DOMAINS;
          if (((left > 0 || timedOut || downloadSize == 0) && !full) || stopLoad || tooFew) {
            if (blocklistSize > savedBlSize) {
              memset(storage + savedBlSize, 0, blocklistSize - savedBlSize);
              blocklistSize = savedBlSize;
            }
            pendingItems = itemsLoaded;
            if (stopLoad) LOG_WRN("Download stopped by user");
            else if (left > 0) LOG_WRN("Download incomplete, %s missing - treated as failed", fmtSize(left));
            else if (timedOut || downloadSize == 0) LOG_WRN("Download incomplete (%s read) - treated as failed", fmtSize(downloadSize));
            else LOG_WRN("Only %lu domains found in %s - not a blocklist, treated as failed", (unsigned long)parsedDomains, fmtSize(downloadSize));
            res = false;
          } else {
            finalizeBlocklist();
            // local change: memory is reserved once at boot and every name is checked against it, so
            // a list that does not fit is cut off at the limit (the rest of the file is not read)
            if (full && !truncatedList) truncatedList = listNum;
            LOG_INF("Download complete, processed %s in %lu secs", fmtSize(downloadSize), (unsigned long)((millis() - loadTime) / 1000));
            LOG_ALT("Loaded %lu blocked domains excluding %lu duplicates, using %s of %s",
                    (unsigned long)(itemsLoaded > 2 ? itemsLoaded - 2 : 0), (unsigned long)duplicates, fmtSize(blocklistSize), fmtStorageSize);
            if (allowEntries) LOG_INF("Of these, %lu are exceptions (@@ rules)", (unsigned long)allowEntries);
            res = true;
          }
        } else LOG_WRN("Unexpected result code %u %s", httpCode, https.errorToString(httpCode).c_str());
      } else LOG_ERR("Connection failed with error: %s", https.errorToString(httpCode).c_str());
    } else {
      char errBuf[100] = {0};
      wclient.lastError(errBuf, 100);
      LOG_ERR("Could not connect to %s, err: %s", url, errBuf);
    }
    https.end();
  } 

  remoteServerClose(wclient);
  return res;
}

static bool downloadBlockList() {
  // local change: primary URL (must succeed) plus optional extra URLs (best effort), merged and deduplicated
  const char* urls[] = {fileURL, fileURL2, fileURL3};
  bool res = false;
  int extras = 0, extrasOk = 0;
  listTotal = 0;
  listNum = 0;
  truncatedList = 0;
  for (int i = 0; i < 3; i++) if (urls[i][0]) listTotal++;
  for (int i = 0; i < 3 && !stopLoad; i++) {
    if (!urls[i][0]) continue;
    if (truncatedList) {
      LOG_ALT("Blocklist limit reached, extra blocklist %s skipped", urls[i]);
      extras++;
      continue;
    }
    listNum++;
    bool ok = downloadOne(urls[i]);
    if (i == 0) {
      res = ok;
      if (!ok) break;                          // primary failed: caller keeps the previous list
    } else {
      extras++;
      if (ok) extrasOk++;
      else LOG_ALT("Extra blocklist %s failed to load, skipped", urls[i]);
    }
  }
  if (stopLoad) {
    // local change: a stop is a failed load - the caller restores the previous list, nothing is saved
    LOG_ALT("Blocklist load stopped by user request");
    setProg("Stopped");
    return false;
  }
  if (res && extras) LOG_ALT("Blocklists loaded: primary + %d of %d extra, %lu domains in total",
                             extrasOk, extras, (unsigned long)(itemsLoaded > 2 ? itemsLoaded - 2 : 0));
  if (res && truncatedList) {
    // local change: say so on the page, it used to read "Complete" with only a log line
    char msg[32];
    if (listTotal > 1) snprintf(msg, sizeof(msg), "Limit reached, list %u cut off", truncatedList);
    else strlcpy(msg, "Limit reached, list cut off", sizeof(msg));
    setProg(msg);
  } else setProg(res ? (extrasOk < extras ? "Complete (extra failed)" : "Complete") : "Failed");
  return res;
}

static void loadCustom() {
  // process custom blocklist file entries
  File file;
  uint32_t customAdded = 0, customDeleted = 0;
  if (!STORAGE.exists(CUSTOM_FILE_PATH)) {
    // create file on first call
    file = STORAGE.open(CUSTOM_FILE_PATH, FILE_WRITE);
    if (file) file.close();
    else LOG_WRN("Failed to create file %s", CUSTOM_FILE_PATH);
  } else {
    // read in entries
    file = STORAGE.open(CUSTOM_FILE_PATH, FILE_READ);
    char domName[IN_FILE_NAME_LEN];
    while (file.available()) {
      bool doAdd = true;
      String customLineStr = file.readStringUntil('\n');
      customLineStr.trim();
      if (customLineStr.length()) {
        if (customLineStr.charAt(0) == '#') {
          doAdd = false;  // deletion
          strlcpy(domName, customLineStr.substring(1).c_str(), sizeof(domName));
        } else strlcpy(domName, customLineStr.c_str(), sizeof(domName)); // addition
        if (!validDomain(domName)) {
          LOG_WRN("Ignored custom entry %s, not a domain name", domName);
          continue;
        }
        // local change: same rules as the web page, so an unblock below a listed parent survives
        // a reload; replaying the whole file in order gives the user's last decision per name
        blLock();
        bool changed = doAdd ? blockName(domName) : unblockName(domName);
        if (changed && doAdd) customAdded++;
        else if (changed) customDeleted++;
        else LOG_VRB("Custom %s of %s already applied", doAdd ? "addition" : "deletion", domName);
        blUnlock();
      }
    }
    file.close();
  }
  LOG_ALT("Loaded %lu custom blocked domains, unblocked %lu domains", customAdded, customDeleted);
}

static void showBlockList(int maxItems = 0) {
  // for info
  if (!maxItems) maxItems = itemsLoaded;
  for (int i = 0; i < maxItems; i++) LOG_RAW("%d: %s\n", i, storage + ptrs[i]);
  LOG_RAW("Total %lu items\n", itemsLoaded);
}

/* incremental CRC32 (standard zlib CRC-32)
 * local change: table driven ROM routine instead of bit by bit; it handles the ~ pre/post
 * conditioning itself and continues from a previous result, so stored snapshots stay valid */
static uint32_t crc32_begin() { return 0; }
static uint32_t crc32_upd(uint32_t c, const uint8_t* d, size_t n) { return esp_rom_crc32_le(c, d, n); }
static uint32_t crc32_end(uint32_t c) { return c; }

static inline void snapSplit(const char* prev, size_t prevLen, const char* cur, size_t cl, size_t& ml, size_t& sl) {
  // front coding: length of prefix shared with the previous name, and the rest
  ml = 0;
  while (ml < cl && ml < prevLen && ml < 255 && cur[ml] == prev[ml]) ml++;
  sl = cl - ml;
  if (sl > 255) { ml -= (sl - 255); sl = 255; }
}

/* Logs the reason, closes the snapshot file, and bails out.
   GCC/Clang string-concatenation with __VA_ARGS__ keeps printf formatting. */
#pragma pack(push, 1)
struct SnapHdr {
  uint32_t magic, items, blsize;
  uint32_t blockCnt, allowCnt, duplicates;
  uint32_t rawLen, compLen, crc;
  uint16_t ver;
};
#pragma pack(pop)

#define SNAP_FAIL(...)                                        \
  do {                                                        \
    LOG_WRN("Snapshot rejected: " __VA_ARGS__);               \
    f.close();                                                \
    return false;                                             \
  } while (0)

#define SNAP_PATH DATA_DIR "/blsnap.bin"
#define SNAP_MAGIC 0x314C4253   // "SBL1"
#define SNAP_VER   1

/* Persist the used portion of the arena, compressed. Called after every
 * successful download; LittleFS wear-leveling makes 1 write/day trivial. */
static void saveSnapshot() {
  if (itemsLoaded < 3 || blocklistSize < 4096) {
    LOG_WRN("Snap skip: tiny");
    return;
  }

  // local change: pass 1 encodes without writing - exact sizes and CRC - so an unchanged list
  // (most days) is not rewritten: saves flash wear and the CPU stalls of a multi-MB flash write
  uint32_t packedBlSize = 0, encBytes = 0;
  uint32_t crc = crc32_begin();
  const char* prev = "";
  size_t prevLen = 0;
  for (uint32_t i = 0; i < itemsLoaded; i++) {
    if ((i & 0x1FFF) == 0) vTaskDelay(1);
    const char* cur = storage + ptrs[i];
    size_t maxCur = blocklistSize - ptrs[i];
    size_t cl = strnlen(cur, maxCur);            // BOUNDED strlen
    if (cl >= maxCur) {
      LOG_ERR("Snap: entry %u UNTERMINATED at offset %u", (unsigned)i, (unsigned)ptrs[i]);
      return;
    }
    size_t ml, sl;
    snapSplit(prev, prevLen, cur, cl, ml, sl);
    uint8_t lens[2] = { (uint8_t)ml, (uint8_t)sl };
    crc = crc32_upd(crc, lens, 2);
    if (sl) crc = crc32_upd(crc, (const uint8_t*)cur + ml, sl);
    encBytes += 2 + sl;
    packedBlSize += cl + 1;
    prev = cur;
    prevLen = cl;
  }
  uint32_t finalCrc = crc32_end(crc);

  File old = STORAGE.open(SNAP_PATH, FILE_READ);
  if (old) {
    SnapHdr oh;
    uint32_t oldCrc = 0;
    bool same = old.size() == sizeof(oh) + encBytes + sizeof(oldCrc)
             && old.read((uint8_t*)&oh, sizeof(oh)) == sizeof(oh)
             && oh.magic == SNAP_MAGIC && oh.ver == SNAP_VER && oh.items == itemsLoaded && oh.blsize == packedBlSize
             && old.seek(old.size() - sizeof(oldCrc))
             && old.read((uint8_t*)&oldCrc, sizeof(oldCrc)) == sizeof(oldCrc) && oldCrc == finalCrc;
    old.close();
    if (same) {
      LOG_INF("Snapshot unchanged (%u items), flash not rewritten", (unsigned)itemsLoaded);
      return;
    }
  }

  // LittleFS space check (exact size + margin; the old file is only removed after the new one is written)
  uint32_t needed = sizeof(SnapHdr) + encBytes + sizeof(uint32_t) + 4096;
  uint32_t freeFs = STORAGE.totalBytes() - STORAGE.usedBytes();
  if (freeFs < needed) {
    LOG_WRN("Snap skipped: flash free %uKB < needed ~%uKB",
            (unsigned)(freeFs / 1024), (unsigned)(needed / 1024));
    return;
  }

  SnapHdr h;
  memset(&h, 0, sizeof(h));
  h.magic = SNAP_MAGIC;
  h.ver = SNAP_VER;
  h.items = itemsLoaded;
  h.blsize = packedBlSize;
  h.blockCnt = blockCnt;
  h.allowCnt = allowCnt;
  h.duplicates = duplicates;

  char tmpPath[80];
  snprintf(tmpPath, sizeof(tmpPath), "%s.tmp", SNAP_PATH);

  File f = STORAGE.open(tmpPath, FILE_WRITE);
  if (!f) {
    LOG_ERR("Snap OPEN FAILED: %s", tmpPath);
    return;
  }
  bool ok = f.write((uint8_t*)&h, sizeof(h)) == sizeof(h);
  uint32_t t0 = millis();

  // pass 2: write. Buffered, and throttled: every flash erase/program disables the cache on BOTH
  // cores, so give dnsTask / lwIP / the ETH driver a window every 4 KB (local change)
  uint8_t buf[512];
  size_t bufIdx = 0, sinceYield = 0;
  auto flushBuffer = [&]() -> bool {
    if (bufIdx > 0) {
      if (f.write(buf, bufIdx) != bufIdx) return false;
      sinceYield += bufIdx;
      bufIdx = 0;
      if (sinceYield >= 4096) { sinceYield = 0; vTaskDelay(pdMS_TO_TICKS(10)); }
    }
    return true;
  };
  auto put = [&](const uint8_t* d, size_t n) -> bool {
    while (n) {
      if (bufIdx >= sizeof(buf) && !flushBuffer()) return false;
      size_t chunk = sizeof(buf) - bufIdx;
      if (chunk > n) chunk = n;
      memcpy(buf + bufIdx, d, chunk);
      bufIdx += chunk;
      d += chunk;
      n -= chunk;
    }
    return true;
  };

  prev = "";
  prevLen = 0;
  for (uint32_t i = 0; i < itemsLoaded && ok; i++) {
    const char* cur = storage + ptrs[i];
    size_t cl = strnlen(cur, blocklistSize - ptrs[i]); // verified in pass 1, list unchanged since (downloading)
    size_t ml, sl;
    snapSplit(prev, prevLen, cur, cl, ml, sl);
    uint8_t lens[2] = { (uint8_t)ml, (uint8_t)sl };
    ok = put(lens, 2) && (!sl || put((const uint8_t*)cur + ml, sl));
    prev = cur;
    prevLen = cl;
  }
  if (ok) ok = flushBuffer() && f.write((uint8_t*)&finalCrc, sizeof(finalCrc)) == sizeof(finalCrc);
  f.close();

  if (!ok) {
    LOG_ERR("Snap WRITE FAILED. Cleaning up temporary files.");
    STORAGE.remove(tmpPath);
    return;
  }

  STORAGE.remove(SNAP_PATH);
  if (!STORAGE.rename(tmpPath, SNAP_PATH)) {
    LOG_ERR("Snap RENAME FAILED from %s to %s", tmpPath, SNAP_PATH);
    STORAGE.remove(tmpPath);
    return;
  }

  LOG_INF("Snap SAVED: %u items, %uKB raw -> %uKB enc (%u%%) in %ums",
          (unsigned)itemsLoaded,
          (unsigned)(blocklistSize / 1024),
          (unsigned)((encBytes + sizeof(h)) / 1024),
          (unsigned)((encBytes + sizeof(h)) * 100 / (blocklistSize ? blocklistSize : 1)),
          (unsigned)(millis() - t0));
}

static void resetBlocklistStorage();

/* Restore arena from snapshot. No WiFi / no valid clock required.
 * The sorted pointer table is rebuilt by walking the NUL-separated
 * entries, then verified against the stored item count. */
static bool loadSnapshot() {
  File f = STORAGE.open(SNAP_PATH, FILE_READ);
  if (!f) {
    LOG_INF("No snapshot yet (%s)", SNAP_PATH);
    return false;
  }
  time_t snapTime = f.getLastWrite(); // local change: age of the saved list (0 / 1970 if unknown)

  SnapHdr h;
  if (f.read((uint8_t*)&h, sizeof(h)) != sizeof(h)) {
    f.close();
    SNAP_FAIL("header read");
  }
  if (h.magic != SNAP_MAGIC) {
    f.close();
    SNAP_FAIL("bad magic");
  }
  if (h.ver   != SNAP_VER) {
    f.close();
    SNAP_FAIL("version %u", h.ver);
  }
  if (h.items < 2 || h.items > maxDomains) {
    f.close();
    SNAP_FAIL("item count %lu", (unsigned long)h.items);
  }
  if (h.blsize == 0 || h.blsize > storageSize) {
    f.close();
    SNAP_FAIL("arena %luKB exceeds storage %luKB",
              (unsigned long)(h.blsize / 1024), (unsigned long)(storageSize / 1024));
  }

  blLock();
  blocklistReady = false;
  lastBlockedDomain[0] = 0;
  itemsLoaded = 0; // local change: web UI checks search [0, itemsLoaded) while the table is rebuilt
  pendingItems = 0;
  allowEntries = 0;
  blUnlock();

  memset(ptrs, 0, (maxDomains + 2) * sizeof(uint32_t));
  uint32_t crc = crc32_begin();
  uint32_t pos = 0, idx = 0, enc = 0;
  uint32_t prevPtr = 0;
  bool havePrev = false, ok = true;

  // Stream reader buffer to maximize SPI Flash throughput on ESP32-S3
  uint8_t buf[512];
  size_t bufIdx = 0;
  size_t bufLen = 0;

  auto fillBuffer = [&]() -> bool {
    if (bufIdx >= bufLen) {
      int readBytes = f.read(buf, sizeof(buf));
      if (readBytes <= 0) return false;
      bufLen = readBytes;
      bufIdx = 0;
    }
    return true;
  };

  auto readBufferedBytes = [&](uint8_t* dest, size_t count) -> bool {
    size_t copied = 0;
    while (copied < count) {
      if (!fillBuffer()) return false;
      size_t chunk = bufLen - bufIdx;
      if (chunk > (count - copied)) chunk = count - copied;
      memcpy(dest + copied, buf + bufIdx, chunk);
      bufIdx += chunk;
      copied += chunk;
    }
    return true;
  };

  while (idx < h.items && ok) {
    // Keep Watchdog active during execution bursts
    if ((idx & 0x7FF) == 0) {
      vTaskDelay(pdMS_TO_TICKS(1));
    }

    uint8_t lens[2];
    if (!readBufferedBytes(lens, 2)) { ok = false; break; }
    crc = crc32_upd(crc, lens, 2); 
    enc += 2;
    size_t ml = lens[0], sl = lens[1];

    ptrs[idx] = pos;
    // local change: bounds check for every entry (was only when sl > 0, so prefix-only entries of a
    // corrupt file could write past the arena before the CRC check at the end)
    if (pos + ml + sl + 1 > h.blsize) { ok = false; break; }
    if (ml) {                                   // shared prefix from neighbour
      if (!havePrev || ml > strlen(storage + prevPtr)) { ok = false; break; }
      memcpy(storage + pos, storage + prevPtr, ml);
    }
    if (sl) {
      if (!readBufferedBytes((uint8_t*)storage + pos + ml, sl)) { ok = false; break; }
      crc = crc32_upd(crc, (const uint8_t*)storage + pos + ml, sl);
    }
    storage[pos + ml + sl] = 0;
    enc += sl;
    prevPtr = pos; 
    havePrev = true;
    pos += ml + sl + 1;
    idx++;
  }
  
  uint32_t computedCrc = crc32_end(crc);
  uint32_t fileCrc = 0;
  
  // Extract trailing 4-byte checksum using the active optimization buffer stream
  if (ok) {
    if (!readBufferedBytes((uint8_t*)&fileCrc, sizeof(fileCrc))) {
      ok = false;
    }
  }
  f.close();

  if (!ok || idx != h.items || pos != h.blsize || computedCrc != fileCrc) {
    LOG_WRN("Snapshot invalid (%s)",
            computedCrc != fileCrc ? "CRC" : idx != h.items ? "count" : "bounds");
    resetBlocklistStorage();
    return false;
  }
  
  blLock();
  ptrs[idx] = pos;                              // trailing sentinel
  blocklistSize = h.blsize;
  itemsLoaded = h.items;
  pendingItems = itemsLoaded;
  countExceptions();
  // local change: query counters are not restored - they jumped back to the snapshot's values
  duplicates = h.duplicates;
  lastLoadMs = millis();
  lastLoadEpoch = snapTime;
  startupFailure[0] = 0;
  lastBlockedDomain[0] = 0;
  blocklistReady = true;
  blUnlock();
  
  LOG_ALT("Restored %lu domains (%s) from snapshot", (unsigned long)(itemsLoaded - 2), fmtSize(blocklistSize));
  return true;
}

/* Reset storage to the primed ("!" + "#") state so a retry never inherits
 * partial data from an interrupted download (dedupe counts, truncation). */
static void resetBlocklistStorage() {
  blLock();
  blocklistReady = false;
  lastBlockedDomain[0] = 0;
  itemsLoaded = 0;
  pendingItems = 0;
  allowEntries = 0;
  blUnlock();
  // local change: the ~7 MB clear runs outside the lock (it stalled every DNS query ~0.1 s);
  // lookups skip the list while it is not ready
  memset(ptrs, 0, (maxDomains + 2) * sizeof(uint32_t));
  memset(storage, 0, storageSize);  // ← FULL WIPE (was: maxDomLen + 8)
  blLock();
  // prime domain storage for binary search to prevent pointer 0 being returned
  memcpy(storage, "!", 1); // always first so ptrs[0] = 0
  blocklistSize = 2;
  itemsLoaded = 1;
  duplicates = 0; // don't carry a restored snapshot's duplicate count into a fresh rebuild
  addDomain(0, "#", 1);
  blocklistReady = true;
  blUnlock();
}

static bool loadBlockList(const char* reason) {
  // local change: runs only from doAppPing() (statusCheckTask); DNS keeps answering throughout,
  // from the previous list until the rebuild starts, then unfiltered for the download + sort
  if (downloading) {
    LOG_WRN("Ignore request as download in progress");
    return false;
  }
  if (!storage || !ptrs) return false;
  if (!fileURL[0]) {
    LOG_ALT("Enter blocklist URL on web page ...");
    downloadPending = false;
    return false;
  }
  if (!timeSynchronized && useSecure) {
    LOG_WRN("%s load postponed until the clock is set (needed to check certificates)", reason);
    downloadPending = true;
    return false;
  }
  downloading = true;
  stopLoad = false;      // local change: a Stop pressed earlier no longer cancels this load
  remoteServerReset();   // local change: TLS failure counter was never reset, 5 failures blocked all loads
  duplicates = 0;
  setProg("0.0%");
  LOG_INF("%s load of latest blocklist", reason);

  /* REPLACE semantics: a successful full download rebuilds the list from scratch
   * Rollback safety: the previous generation lives in the flash snapshot.
   * Without a snapshot (very first ever run or not enabled), fall back to merge-mode */
  bool canReplace = useSnap && STORAGE.exists(SNAP_PATH);
  setLamp(DevStatus::DOWNLOAD); //Change Status LED
  if (canReplace && itemsLoaded > 2) resetBlocklistStorage(); // fresh build, not merge
  bool res = downloadBlockList();
  if (res) {
    setLamp(DevStatus::READY); //Change Status LED
    lastLoadMs = millis();
    lastLoadEpoch = getEpoch();
    startupFailure[0] = 0;
    downloadPending = false;
    if (useSnap) saveSnapshot(); // new generation persisted (skipped if unchanged)
  } else {
    if (canReplace) {
      /* rebuild failed - reinstate previous generation from flash */
      resetBlocklistStorage();
      if (useSnap) loadSnapshot();
    } else if (itemsLoaded <= 2) resetBlocklistStorage();
    setLamp(DevStatus::OFFLINE); //Change Status LED
    if (itemsLoaded <= 2) {
      if (netMode == 0 && !ST_SSID[0])
        LOG_ALT("First-time setup: set router SSID/Password in Network Settings");
      else {
        snprintf(startupFailure, SF_LEN, STARTUP_FAIL "Blocklist URL %s failed to load", fileURL);
        setLamp(DevStatus::FAILURE); //Change Status LED
        LOG_WRN("%s", startupFailure);
      }
    } else LOG_WRN("%s load failed - serving previous %lu-domain list", reason, (unsigned long)(itemsLoaded - 2));
    if (!stopLoad) {
      // local change: retry - soon while nothing is blocked, hourly while the old list serves
      uint32_t mins = itemsLoaded > 2 ? 60 : 10;
      downloadPending = true;
      retryAtMs = millis() + mins * 60 * 1000;
      LOG_INF("Blocklist download retry in %lu min", (unsigned long)mins);
      setProg(itemsLoaded > 2 ? "Failed, using saved list" : "Failed");
    }
  }
  loadCustom();  // apply user provided rules either way
  downloading = false;
  return res;
}

bool appSetup() {
  if (!blMutex) blMutex = xSemaphoreCreateMutex();
  useConfiguredDns();
  // local change: pages are compiled in; old downloaded copies in /data would only cause confusion
  for (const char* f : {INDEX_PAGE_PATH, COMMON_JS_PATH}) {
    if (STORAGE.exists(f)) {
      STORAGE.remove(f);
      LOG_INF("Removed %s, web pages are built into the firmware", f);
    }
  }
  ptrs = (uint32_t*)ps_calloc((maxDomains + 2), sizeof(uint32_t)); // for sorted pointers
  dnsCacheInit(); // local change: DNS cache + pending table in PSRAM before blocklist takes the rest
  size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM);
  storageSize = largest > minMemory ? largest - minMemory : 0;
  if (!ptrs || storageSize < ONEMEG * 3) {
    snprintf(startupFailure, SF_LEN, STARTUP_FAIL "Insufficient PSRAM - reduce maxDomains");
    LOG_ERR("%s", startupFailure);
    prepDNS(); // local change: still forward DNS (unfiltered) rather than leave the LAN without DNS
    appSetupDone = true;
    return false;
  }
  strcpy(fmtStorageSize, fmtSize(storageSize));
  storage = (char*)ps_malloc(storageSize); // zeroed by resetBlocklistStorage()
  if (!storage) {
    snprintf(startupFailure, SF_LEN, STARTUP_FAIL "Failed to allocate %s domain storage", fmtStorageSize);
    LOG_ERR("%s", startupFailure);
    prepDNS();
    appSetupDone = true;
    return false;
  }
  // ~28 bytes consumed per domain incl. pointer
  LOG_INF("Blocklist capacity: %s storage, approx %lu domains, limit %u",
          fmtStorageSize, (uint32_t)(storageSize / 28), maxDomains);
  resetBlocklistStorage();
  updateConfigVect("blockCnt", "0");
  updateConfigVect("allowCnt", "0");
  updateConfigVect("pauseLeft", "Off"); // local change: a reboot always resumes blocking
  if (netMode == 0 && !ST_SSID[0]) setLamp(DevStatus::AP_MODE);   // setup-needed state ASAP
  // local change: DNS first. It forwards (unfiltered) from here on; the saved list is restored
  // in ~1 s and the download happens later from doAppPing(), never before DNS is up.
  prepDNS();
  bool restored = useSnap && loadSnapshot();
  if (restored) {
    setProg("From Flash");
    loadCustom();
    setLamp(DevStatus::READY);
  } else if (!fileURL[0]) LOG_ALT("Enter blocklist URL on web page ...");
  downloadPending = !restored;
  if (netMode == 0 && !ST_SSID[0]) setLamp(DevStatus::AP_MODE); //Change Status LED
  appSetupDone = true;
  runStatusCheck(); // start the download now if network and clock allow
  return true;
}

/************************ webServer callbacks *************************/

bool updateAppStatus(const char* variable, const char* value, bool fromUser) {
  // update vars from configs and browser input
  bool res = true;
  int intVal = atoi(value);
  if (!strcmp(variable, "custom")) {
    // update config for latest stats to return on next main page call
    char cntStr[20];
    sprintf(cntStr, "%lu", blockCnt);
    updateConfigVect("blockCnt", cntStr);
    sprintf(cntStr, "%lu", allowCnt);
    updateConfigVect("allowCnt", cntStr);
    // local change: uptime for the statistics card, and the device-wide verbose logging state so
    // every open browser shows the switch as it really is (both display only, config group 2)
    formatElapsedTime(cntStr, millis());
    updateConfigVect("upTime", cntStr);
    updateConfigVect("verbose", dbgVerbose ? "1" : "0");
    // local change: one-line status for the main page
    char st[100], when[32] = "";
    unsigned long doms = itemsLoaded > 2 + allowEntries ? itemsLoaded - 2 - allowEntries : 0; // without exceptions
    if (lastLoadEpoch > 1600000000) strftime(when, sizeof(when), " · updated %d-%m %H:%M", localtime(&lastLoadEpoch));
    if (downloading) snprintf(st, sizeof(st), "Updating blocklist %s", progText);
    else if (!adBlockOn) snprintf(st, sizeof(st), "OFF · %lu domains%s", doms, when);
    else if (blockingPaused()) {
      time_t until = getEpoch() + (time_t)((pauseUntilMs - millis()) / 1000);
      char untilStr[8];
      strftime(untilStr, sizeof(untilStr), "%H:%M", localtime(&until));
      snprintf(st, sizeof(st), "PAUSED until %s · %lu domains%s", untilStr, doms, when);
    }
    else if (!doms) snprintf(st, sizeof(st), "No blocklist loaded%s", downloadPending ? ", download pending" : "");
    else snprintf(st, sizeof(st), "Blocking · %lu domains%s", doms, when);
    updateConfigVect("blStatus", st);
  }
  else if (!strcmp(variable, "fileURLc")) strncpy(fileURL, value, IN_FILE_NAME_LEN - 1);
  else if (!strcmp(variable, "fileURL2")) strlcpy(fileURL2, value, sizeof(fileURL2)); // local change
  else if (!strcmp(variable, "fileURL3")) strlcpy(fileURL3, value, sizeof(fileURL3)); // local change
  else if (!strcmp(variable, "maxDomains")) {
    // local change: the pointer table is sized once at boot - a live change overflowed it
    size_t v = (size_t)constrain(intVal, 10, 1000) * 1000;
    if (!ptrs) maxDomains = v;
    else if (v != maxDomains) LOG_ALT("Max domains change applies after a restart");
  }
  else if (!strcmp(variable, "minMemory")) minMemory = intVal * 1024;
  else if (!strcmp(variable, "maxDomLen")) maxDomLen = intVal;
  else if (!strcmp(variable, "showBL")) showBlockList(intVal); // not on web page
  else if (!strcmp(variable, "useSnap")) useSnap = (bool)intVal;
  else if (!strcmp(variable, "rebindOn")) rebindProtect = (bool)intVal; // local change
  else if (!strcmp(variable, "rebindOk")) strlcpy(rebindAllow, value, sizeof(rebindAllow)); // local change
  else if (fromUser && !strcmp(variable, "xStop")) {
    if (!downloading) ACTION_RESULT("No blocklist download in progress"); // local change: was left set
    else {
      stopLoad = true;
      ACTION_RESULT("Blocklist load being stopped");
    }
  }
  // add user supplied domain name to blocklist unless a duplicate or invalid
  else if (fromUser && !strcmp(variable, "uLoad")) checkDomain(value, true, false);
  // delete user supplied domain name from blocklist if present
  else if (fromUser && !strcmp(variable, "vLoad")) checkDomain(value, false, true);
  // check if user supplied domain name in blocklist
  else if (fromUser && !strcmp(variable, "wLoad")) checkDomain(value, false, false);
  else if (fromUser && !strcmp(variable, "zLoad")) {
    // local change: reload in place in statusCheckTask - no restart, DNS keeps working
    if (value[0] && strcmp(value, fileURL) != 0) {
      if (strncmp(value, "https://", 8)) {
        ACTION_RESULT("Blocklist URL must start with https://");
        return res;
      }
      /* genuinely new source: persist */
      strlcpy(fileURL, value, sizeof(fileURL));
      updateConfigVect("fileURLc", value);
      updateStatus("save", "0");
    }
    if (downloading) ACTION_RESULT("Blocklist download already in progress");
    else {
      reloadRequested = true;
      runStatusCheck();
      ACTION_RESULT("Reloading blocklist, DNS keeps working");
    }
  }
  else if (fromUser && !strcmp(variable, "zzCustom")) {
    STORAGE.remove(CUSTOM_FILE_PATH);
    ACTION_RESULT("Deleted custom blocklist file");
  }
  else if (fromUser && !strcmp(variable, "pauseMin")) {
    // local change: pause blocking for N minutes (0 = resume now); not persisted, a reboot resumes
    if (intVal > 0 && intVal <= 24 * 60) {
      pauseUntilMs = millis() + (uint32_t)intVal * 60000;
      pauseOn = true;
      pauseShown = true;
      time_t until = getEpoch() + intVal * 60;
      char untilStr[40];
      strftime(untilStr, sizeof(untilStr), "Paused until %H:%M", localtime(&until));
      updateConfigVect("pauseLeft", untilStr);
      ACTION_RESULT("Ad blocking paused for %d min", intVal);
    } else {
      pauseOn = false;
      pauseShown = false;
      updateConfigVect("pauseLeft", "Off");
      ACTION_RESULT("Ad blocking resumed");
    }
  }
  else if (!strcmp(variable, "zzzAdblockOn")) {
    bool was = adBlockOn;
    adBlockOn = (bool)intVal;
    if (fromUser && was != adBlockOn) {
      // local change: persist at once, it was lost on the next restart unless something else saved
      updateConfigVect(variable, value);
      updateStatus("save", "0");
    }
    if (adBlockOn) LOG_ALT("Ad blocking enabled");
    else LOG_WRN("Ad blocking disabled");
  }
  else if (!strcmp(variable, "lampPin")) lampPin = intVal;
  else if (!strcmp(variable, "lampActiveHi")) lampActiveHi = (bool)intVal;
  else if (!strcmp(variable, "lampType")) lampType = intVal;
  else if (!strcmp(variable, "lampLevel")) lampLevel = intVal;
  return res;
}

void appSpecificWsBinHandler(uint8_t* wsMsg, size_t wsMsgLen) {
  LOG_ERR("Unexpected websocket binary frame");
}

void appSpecificWsHandler(const char* wsMsg) {
  // message from web socket
  int wsLen = strlen(wsMsg) - 1;
  switch ((char)wsMsg[0]) {
    case 'X':
    break;
    case 'H':
      // keepalive heartbeat, return status
    break;
    case 'S':
      // status request
      buildJsonString(wsLen); // required config number
      LOG_RAW("%s\n", jsonBuff);
    break;
    case 'U':
      // update or control request
      memcpy(jsonBuff, wsMsg + 1, wsLen); // remove 'U'
      parseJson(wsLen);
    break;
    case 'K':
      // kill websocket connection
      killSocket();
    break;
    default:
      LOG_WRN("unknown command %c", (char)wsMsg[0]);
    break;
  }
}

char* buildAppJsonString(bool filter) {
  // build app specific part of json string
  char* p = jsonBuff + 1;
  return p;
}

/************** web request checks and built-in pages (called from webServer.cpp) **************/

static bool getHdr(httpd_req_t* req, const char* field, char* buf, size_t bufLen, bool* tooLong = NULL) {
  size_t len = httpd_req_get_hdr_value_len(req, field);
  if (tooLong) *tooLong = (len >= bufLen);
  if (!len || len >= bufLen) return false;
  return httpd_req_get_hdr_value_str(req, field, buf, bufLen) == ESP_OK;
}

static bool isLocalHostName(const char* host) {
  // allow IP literals, single-label names and private-use suffixes, reject public domains
  if (!host[0] || host[0] == '[') return true;
  bool numeric = true, hasDot = false;
  for (const char* p = host; *p; p++) {
    if (*p == '.') hasDot = true;
    else if (!isdigit((unsigned char)*p)) numeric = false;
  }
  if (numeric || !hasDot) return true;
  static const char* suffixes[] = {".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".fritz.box"};
  size_t n = strlen(host);
  for (const char* s : suffixes) {
    size_t sl = strlen(s);
    if (n > sl && !strcasecmp(host + n - sl, s)) return true;
  }
  return false;
}

static void clientAddr(httpd_req_t* req, char* out, size_t outLen) {
  // client IP for log lines (httpd listens on IPv6, so IPv4 arrives IPv4-mapped)
  struct sockaddr_storage sa;
  socklen_t saLen = sizeof(sa);
  strlcpy(out, "?", outLen);
  if (getpeername(httpd_req_to_sockfd(req), (struct sockaddr*)&sa, &saLen)) return;
  if (sa.ss_family == AF_INET) inet_ntop(AF_INET, &((struct sockaddr_in*)&sa)->sin_addr, out, outLen);
  else if (sa.ss_family == AF_INET6) {
    const uint8_t* b = (const uint8_t*)&((struct sockaddr_in6*)&sa)->sin6_addr;
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    inet_ntop(memcmp(b, mapped, 12) ? AF_INET6 : AF_INET, memcmp(b, mapped, 12) ? b : b + 12, out, outLen);
  }
}

static bool rejectRequest(httpd_req_t* req, const char* why) {
  // name the sender (IP, and the device part of its User-Agent, e.g. "Windows NT 10.0; Win64; x64"
  // or "curl/8.9.0") so the source can be found. Log lines hold 128 chars: URL last.
  char ip[46], ua[160] = "", dev[40];
  clientAddr(req, ip, sizeof(ip));
  esp_err_t uaRes = httpd_req_get_hdr_value_str(req, "User-Agent", ua, sizeof(ua));
  if (uaRes != ESP_OK && uaRes != ESP_ERR_HTTPD_RESULT_TRUNC) ua[0] = 0;
  const char* open = strchr(ua, '(');
  if (open) {
    size_t n = strcspn(open + 1, ")");
    snprintf(dev, sizeof(dev), "%.*s", (int)n, open + 1);
  } else snprintf(dev, sizeof(dev), "%s", ua[0] ? ua : "no User-Agent");
  LOG_WRN("Blocked %s from %s [%s], %s: %s", HTTP_METHOD_STRING(req->method), ip, dev, why, req->uri);
  httpd_resp_set_status(req, "403 Forbidden");
  httpd_resp_sendstr(req, "Request blocked");
  return false;
}

static bool passiveGet(httpd_req_t* req) {
  // page loads and the event stream: no side effects, readable only by same-origin pages
  return req->method == HTTP_GET && (!strcmp(req->uri, "/") || !strncmp(req->uri, "/web?", 5)
         || !strcmp(req->uri, "/sse") || !strcmp(req->uri, "/sustain"));
}

bool appSpecificRequestCheck(httpd_req_t* req) {
  // local change: reject cross-site requests (CSRF, drive-by OTA upload) and DNS-rebinding Host names.
  // Requests without browser headers (curl, scripts) only need the X-AdBlocker header.
  char hostPort[80] = "", host[80], buf[96];
  bool tooLong = false;
  getHdr(req, "Host", hostPort, sizeof(hostPort), &tooLong);
  if (tooLong) return rejectRequest(req, "Host header too long");
  strcpy(host, hostPort);
  if (host[0] != '[') { char* c = strchr(host, ':'); if (c) *c = 0; }
  if (!isLocalHostName(host)) return rejectRequest(req, "non-local Host (DNS rebinding?)");

  // Browsers send Sec-Fetch-* only to https/localhost and no Origin on GET, so on http://<ip> any
  // website could change settings with <img src="/control?...">. Every request with side effects
  // must carry a custom header, which a cross-site page cannot add without a CORS preflight, and
  // a cross-site request is refused below by its Origin. The pages add it; for curl use
  // -H "X-AdBlocker: 1". Exception: while the device is not connected to a network it can only be
  // reached over its own hotspot, where the generic setup page (setupAssist.cpp) sends no header.
  if (!passiveGet(req) && netIsConnected() && !httpd_req_get_hdr_value_len(req, "X-AdBlocker"))
    return rejectRequest(req, "missing X-AdBlocker header");

  if (getHdr(req, "Sec-Fetch-Site", buf, sizeof(buf))) {
    if (!strcmp(buf, "cross-site")) {
      // only allow plain page navigation from another site (e.g. a link), never actions
      char mode[16] = "";
      getHdr(req, "Sec-Fetch-Mode", mode, sizeof(mode));
      bool pageNav = req->method == HTTP_GET && !strcmp(mode, "navigate") && (!strcmp(req->uri, "/") || !strncmp(req->uri, "/web?", 5));
      if (!pageNav) return rejectRequest(req, "cross-site");
    }
  } else if (getHdr(req, "Origin", buf, sizeof(buf), &tooLong) || tooLong) {
    // older browsers without Fetch Metadata: Origin must match Host
    const char* o = tooLong ? NULL : strstr(buf, "://");
    if (!o || strcasecmp(o + 3, hostPort)) return rejectRequest(req, "foreign Origin");
  }
  return true;
}

static void setPageSecurityHeaders(httpd_req_t* req) {
  // no framing (clickjacking) and no script / connections to other origins, so even injected
  // markup cannot load attacker code or fetch a firmware image
  httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
  httpd_resp_set_hdr(req, "Content-Security-Policy",
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'");
}

esp_err_t appSpecificPageHandler(httpd_req_t* req, const char* name) {
  // local change: AdBlocker.htm and common.js are compiled into the firmware (webPages.h, generated
  // by extras/embed_web.py), so the pages always match the firmware. ESP_FAIL: not a built-in page.
  const char* base = strrchr(name, '/');
  base = base ? base + 1 : name;
  const EmbeddedPage* pg = NULL;
  for (const EmbeddedPage& p : embeddedPages) if (!strcmp(p.name, base)) pg = &p;
  if (!pg) return ESP_FAIL;
  char inTag[24];
  if (httpd_req_get_hdr_value_str(req, "If-None-Match", inTag, sizeof(inTag)) == ESP_OK && !strcmp(inTag, pg->etag)) {
    httpd_resp_set_status(req, "304 Not Modified");
    httpd_resp_send(req, NULL, 0);
    return ESP_OK;
  }
  httpd_resp_set_type(req, pg->mime);
  httpd_resp_set_hdr(req, "Content-Encoding", "gzip");
  httpd_resp_set_hdr(req, "Cache-Control", "no-cache");
  httpd_resp_set_hdr(req, "ETag", pg->etag);
  httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
  if (!strcmp(pg->mime, "text/html")) setPageSecurityHeaders(req);
  httpd_resp_send(req, (const char*)pg->data, pg->len);
  return ESP_OK;
}

/************** the device's own DNS lookups **************/

static void useConfiguredDns() {
  // local change: the device's own lookups (blocklist download, NTP, OTA checks) use ST_ns1/ST_ns2,
  // never the DHCP-provided DNS. When the router hands out this AdBlocker as DNS server, the device
  // would otherwise ask itself at boot before its DNS server is running, and the blocklist fails to
  // load. Applied on every new IP and on every ping (DHCP lease renewals overwrite the servers).
  esp_netif_t* nif = netMode > 0 ? ETH.netif() : WiFi.STA.netif();
  if (!nif) return;
  const char* servers[] = {ST_ns1, ST_ns2};
  const esp_netif_dns_type_t types[] = {ESP_NETIF_DNS_MAIN, ESP_NETIF_DNS_BACKUP};
  for (int i = 0; i < 2; i++) {
    IPAddress ip;
    if (!servers[i][0] || !ip.fromString(servers[i])) continue;
    esp_netif_dns_info_t dns = {};
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = (uint32_t)ip;
    esp_netif_set_dns_info(nif, types[i], &dns);
  }
}

void appNetworkEvents() {
  // called from setup() before startNetwork(): configured DNS servers from the first IP on
  Network.onEvent([](arduino_event_id_t event) { useConfiguredDns(); }, ARDUINO_EVENT_WIFI_STA_GOT_IP);
  Network.onEvent([](arduino_event_id_t event) { useConfiguredDns(); }, ARDUINO_EVENT_ETH_GOT_IP);
}

esp_err_t appSpecificWebHandler(httpd_req_t *req, const char* variable, const char* value) {
  if (!strcmp(variable, "recent")) {
    // local change: recently blocked names, newest first, "HH:MM:SS name" per line
    char out[RECENT_MAX * 76 + 1];
    size_t n = 0;
    out[0] = 0;
    blLock();
    for (int i = 0; i < RECENT_MAX && n < sizeof(out) - 1; i++) {
      int k = (recentHead + RECENT_MAX - 1 - i) % RECENT_MAX;
      if (!recentName[k][0]) break;
      struct tm tmv;
      localtime_r(&recentTime[k], &tmv);
      int w = snprintf(out + n, sizeof(out) - n, "%02d:%02d:%02d %s\n", tmv.tm_hour, tmv.tm_min, tmv.tm_sec, recentName[k]);
      if (w < 0) break;
      n = std::min(n + (size_t)w, sizeof(out) - 1);
    }
    blUnlock();
    httpd_resp_set_type(req, "text/plain");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_send(req, out, n);
    return ESP_OK;
  }
  if (!strcmp(variable, "action")) return ESP_FAIL; // from /update (reply already sent), not used
  // local change: apply /control settings here, so the reply can carry the result of an action
  // (Check / Block / Unblock / Reload / Stop ...) that the page shows next to its button
  lastActionResult[0] = 0;
  updateStatus(variable, value);
  httpd_resp_set_type(req, "text/plain");
  httpd_resp_sendstr(req, lastActionResult[0] ? lastActionResult : NULL);
  lastActionResult[0] = 0;
  return ESP_OK;
}

esp_err_t appSpecificSustainHandler(httpd_req_t* req) {
  return ESP_OK;
}

void externalAlert(const char* subject, const char* message) {
  // alert any configured external servers
}

bool appDataFiles() {
  // callback from setupAssist.cpp, for any app specific files
  return true;
}

void doAppPing(bool timeSynced) {
  // runs in statusCheckTask on every ping / NTP sync / runStatusCheck(); all downloads start here
  useConfiguredDns(); // DHCP lease renewals overwrite the DNS servers in lwIP
  if (pauseShown && !blockingPaused()) {      // local change: timed pause ended
    pauseShown = false;
    updateConfigVect("pauseLeft", "Off");
    LOG_ALT("Ad blocking pause ended, blocking again");
  }
  if (reloadRequested) {
    reloadRequested = false;
    loadBlockList("Reload");
    return;
  }
  if (checkAlarm() && fileURL[0]) {
    loadBlockList("Scheduled");
    return;
  }
  // a saved list restored at boot that is over a day old (device was off) gets refreshed
  static bool ageChecked = false;
  if (!ageChecked && timeSynced && !downloadPending && lastLoadEpoch > 1600000000) {
    ageChecked = true;
    if (getEpoch() - lastLoadEpoch > 26 * 3600) {
      LOG_INF("Saved blocklist is over a day old, refreshing");
      downloadPending = true;
    }
  }
  if (downloadPending && fileURL[0] && netIsConnected() && (timeSynced || !useSecure)
      && (int32_t)(millis() - retryAtMs) >= 0)
    loadBlockList(lastLoadMs ? "Retry" : "Initial");
}

void OTAprereq() {
  stopPing();
}

/************** Default App Configuration **************/
const char* appConfig = R"~(
restart~~99~T~na
ST_SSID~~0~T~Wifi SSID name
ST_Pass~~0~T~Wifi SSID Password
ST_ip~~0~T~Device static IP address
ST_gw~~0~T~Gateway IP address
ST_sn~255.255.255.0~0~T~Network Subnet
ST_ns1~1.1.1.1~0~T~Upstream DNS server 1 (allowed queries go here)
ST_ns2~1.0.0.1~0~T~Upstream DNS server 2
AP_Pass~~0~T~Hotspot password (8+ chars, needed for fallback hotspot)
AP_ip~~0~T~AP Mode IP Address (Blank=192.168.4.1)
AP_sn~~0~T~AP Mode Subnet
AP_gw~~0~T~AP Mode Gateway
useHttps~0~99~C~Enable HTTPS connection to app
useSecure~1~0~C~Verify HTTPS certificates (blocklist download)
allowAP~1~0~C~Start hotspot if network fails (needs hotspot password)
timezone~GMT0~1~T~Timezone string: tinyurl.com/TZstring
logType~0~99~N~Output log selection
Auth_Name~~0~T~Web page user name (optional)
Auth_Pass~~0~T~Web page password (optional, recommended)
formatIfMountFailed~0~1~C~Format File System on Failure
wifiTimeoutSecs~30~0~N~Network check interval (secs)
usePing~1~0~C~Restart network if router stops answering ping
alarmHour~4~1~N~Daily blocklist update hour (0-23)
)~"
// local change: snapshot on by default (16MB partitions.csv); also serves the list at boot while
// a certificate-checked download waits for NTP. saveSnapshot() skips with a warning if flash is short.
"useSnap~1~1~C~Store copy of blocklist in flash\n"
"rebindOn~1~1~C~Block DNS rebinding (public names to private IPs)\n"
"rebindOk~plex.direct~1~T~Domains allowed private IPs (comma separated)\n"
"fileURL2~~1~T~Extra blocklist URL 2 (optional, merged)\n"
"fileURL3~~1~T~Extra blocklist URL 3 (optional, merged)\n"
R"~(
maxDomains~200~1~N~Max domains in thousands (applies after restart)
minMemory~128~1~N~Minimum free memory (KB)
maxDomLen~100~1~N~Max length of domain name
allowCnt~0~2~D~Allowed queries (since restart)
blockCnt~0~2~D~Blocked queries (since restart)
upTime~~2~D~Uptime
verbose~0~2~D~Verbose logging
blStatus~~2~D~Status
fileURLc~https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts~2~D~Current URL for blocklist file
fileURLn~~2~X~Enter new URL for blocklist file or domain
loadProg~0~2~D~Blocklist download progress
)~"
#if CONFIG_IDF_TARGET_ESP32P4 || defined(BOARD_WAVESHARE_S3_ETH)
"netMode~1~3~S:WiFi:Ethernet:Eth+AP~Network interface selection\n"
#else
"netMode~0~3~S:WiFi:Ethernet:Eth+AP~Network interface selection\n"
#endif
R"~(
wLoad~Check~2~A~Check if domain name is blocked
uLoad~Block~2~A~Add to blocklist
vLoad~Unblock~2~A~Remove from blocklist (allow)
zLoad~Reload~2~A~Reload blocklist now (DNS keeps working)
xStop~Stop Load~2~A~Stop Blocklist Load
zzCustom~Clear~2~A~Clear custom blocklist
zzzAdblockOn~1~2~C~Enable AdBlocker
pauseLeft~Off~2~D~Blocking pause status
ethCS~-1~3~N~Ethernet CS pin
ethInt~-1~3~N~Ethernet Interrupt pin
ethRst~-1~3~N~Ethernet Reset pin
ethSclk~-1~3~N~Ethernet SPI clock pin
ethMiso~-1~3~N~Ethernet SPI MISO pin
ethMosi~-1~3~N~Ethernet SPI MOSI pin
lampPin~0~1~N~Led status pin
lampActiveHi~0~1~C~LED active high
lampType~0~1~C~LED is WS2812
lampLevel~2~1~R:0:4:1~Led brightness (0 off)
)~";

// adBlocker specific webpages: standalone OTA page (setup mode, the main page has an OTA tab)
// and startup failure page, same style as the main page
const char* otaPage_html = R"~(
<!DOCTYPE html>
<html>
  <head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="color-scheme" content="light dark">
    <title>ESP32 AdBlocker - OTA Upload</title>
    <link rel="icon" href='data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y="80" font-size="80">⛔</text></svg>'>
    <style>
      /* local change: same palette, header and card style as the main pages (light + dark) */
      :root {
        --buttonReady: #2563eb;
        --buttonHover: #1d4ed8;
        --buttonText: #ffffff;
        --menuBackground: #ffffff;
        --pageText: #1e293b;
        --mutedText: #64748b;
        --itemBorder: #e2e8f0;
        --pageBackground: #f1f5f9;
        --headerBar: #0f172a;
        --headingText: #0f172a;
        --dropBg: #f8fafc;
        --dropHover: #eff6ff;
        --dropBorder: #cbd5e1;
        --okText: #166534;
        --errText: #991b1b;
      }
      @media (prefers-color-scheme: dark) {
        :root {
          --menuBackground: #1e293b;
          --pageText: #e2e8f0;
          --mutedText: #94a3b8;
          --itemBorder: #334155;
          --pageBackground: #0f172a;
          --headerBar: #020617;
          --headingText: #f1f5f9;
          --dropBg: #172033;
          --dropHover: #1e3a8a;
          --dropBorder: #475569;
          --okText: #bbf7d0;
          --errText: #fecaca;
        }
      }
      * { box-sizing: border-box; }
      html, body { min-height: 100%; margin: 0; padding: 0; }
      body {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        background: var(--pageBackground);
        color: var(--pageText);
        font-size: 0.95rem;
        line-height: 1.5;
      }
      .tab {
        position: sticky;
        top: 0;
        z-index: 50;
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.35rem;
        padding: 0.65rem max(1.25rem, calc((100% - 820px) / 2 + 1rem));
        background: var(--headerBar);
        box-shadow: 0 2px 8px rgba(15, 23, 42, 0.15);
      }
      .brand {
        color: #f8fafc;
        font-weight: 700;
        font-size: 1.05rem;
        margin-right: auto;
        padding-right: 1rem;
        letter-spacing: -0.01em;
        white-space: nowrap;
      }
      .brand-host {
        color: #94a3b8;
        font-weight: 500;
        font-size: 0.85rem;
        margin-left: 0.5rem;
        letter-spacing: 0;
      }
      /* menu: same <button> elements and rules as the main page */
      .tab button {
        background: transparent;
        color: #cbd5e1;
        border: none;
        outline: none;
        cursor: pointer;
        padding: 0.45rem 0.9rem;
        margin: 0;
        border-radius: 6px;
        transition: background 0.2s, color 0.2s;
        font-size: 0.92rem;
        font-weight: 600;
      }
      .tab button:hover { background: rgba(255, 255, 255, 0.1); color: #ffffff; }
      .tab button.active { background: var(--buttonReady); color: #ffffff; box-shadow: none; }
      .container { max-width: 820px; margin: 1.5rem auto 3rem auto; padding: 0 1rem; }
      .card {
        background: var(--menuBackground);
        border: 1px solid var(--itemBorder);
        border-radius: 10px;
        box-shadow: 0 1px 4px rgba(15, 23, 42, 0.06);
        padding: 1.25rem;
      }
      .header { font-size: 1.15rem; font-weight: 700; color: var(--headingText); margin-bottom: 0.25rem; }
      .subheader { font-size: 0.88rem; color: var(--mutedText); margin-bottom: 1rem; }
      .upload-box {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        gap: 0.5rem;
        padding: 1.75rem 1rem;
        border: 2px dashed var(--dropBorder);
        border-radius: 8px;
        background: var(--dropBg);
        text-align: center;
        cursor: pointer;
        transition: border-color 0.15s, background 0.15s;
      }
      .upload-box:hover, .upload-box.drag { border-color: var(--buttonReady); background: var(--dropHover); }
      .upload-btn {
        display: inline-block;
        background: var(--buttonReady);
        color: var(--buttonText);
        padding: 0.5rem 1rem;
        border-radius: 6px;
        font-size: 0.88rem;
        font-weight: 600;
      }
      .upload-box:hover .upload-btn { background: var(--buttonHover); }
      .upload-hint { font-size: 0.8rem; color: var(--mutedText); }
      #otafile { display: none; }
      .progress-wrap { margin-top: 1.1rem; }
      progress { width: 100%; height: 10px; accent-color: var(--buttonReady); }
      #status { margin: 0.6rem 0 0.2rem 0; font-weight: 600; color: var(--headingText); min-height: 1.4em; }
      #status.ok { color: var(--okText); }
      #status.err { color: var(--errText); }
      #loaded_n_total {
        margin: 0;
        font-size: 0.82rem;
        color: var(--mutedText);
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Courier New", monospace;
        min-height: 1.2em;
      }
      .notes { margin: 1rem 0 0 0; padding-left: 1.1rem; font-size: 0.82rem; color: var(--mutedText); }
      @media (max-width: 600px) {
        .tab { padding: 0.45rem 0.5rem; gap: 0.25rem; }
        .brand { width: 100%; margin-bottom: 0.2rem; padding-left: 0.25rem; }
        .tab button.tablinks { flex: 1 1 0; min-width: 0; padding: 0.35rem 0.2rem; font-size: 0.8rem; white-space: nowrap; min-height: 36px; }
        .container { margin-top: 0.75rem; padding: 0 0.5rem; }
        .card { padding: 0.8rem; }
      }
    </style>
  </head>
  <body>
    <div class="tab">
      <span class="brand">⛔ ESP32 AdBlocker<span class="brand-host" id="devHost"></span></span>
      <button class="tablinks" onclick="location.href='/'">AdBlocker</button>
      <button class="tablinks" onclick="location.href='/#ShowLog'">Show Log</button>
      <button class="tablinks" onclick="location.href='/#EditConfig'">Edit Config</button>
      <button class="tablinks active">OTA Upload</button>
    </div>
    <div class="container">
      <div class="card">
        <div class="header">OTA &amp; File Upload</div>
        <div class="subheader">Upload new firmware (.bin), which includes the web pages, or a data file such as CA.pem.</div>
        <form id="upload_form" enctype="multipart/form-data" method="post">
          <label class="upload-box" for="otafile" id="dropBox">
            <span class="upload-btn">Choose file</span>
            <span class="upload-hint">or drop it here &ndash; the upload starts as soon as a file is selected</span>
            <input type="file" name="otafile" id="otafile" accept=".bin,.pem,.txt" onchange="otaUploadFile(this.files[0])">
          </label>
          <div class="progress-wrap">
            <progress id="progressOta" value="0" max="100"></progress>
            <div id="status"></div>
            <p id="loaded_n_total"></p>
          </div>
        </form>
        <ul class="notes">
          <li>Firmware: the device restarts after the upload; DNS is back within a few seconds.</li>
          <li>Other files are stored in /data on the device.</li>
        </ul>
      </div>
    </div>

    <script>
      const defaultPort = window.location.protocol == 'http:' ? 80 : 443;
      const webPort = !window.location.port ? defaultPort : window.location.port; // in case alternative ports specified
      const webServer = window.location.protocol + '//' + document.location.hostname + ':' + webPort;
      const $ = document.querySelector.bind(document);
      document.title = location.hostname + ' · OTA Upload';
      $('#devHost').textContent = location.hostname;

      function setStatus(text, cls = '') {
        $("#status").textContent = text;
        $("#status").className = cls;
      }

      // drag and drop onto the upload box
      const box = $('#dropBox');
      ['dragenter', 'dragover'].forEach(ev => box.addEventListener(ev, e => { e.preventDefault(); box.classList.add('drag'); }));
      ['dragleave', 'drop'].forEach(ev => box.addEventListener(ev, e => { e.preventDefault(); box.classList.remove('drag'); }));
      box.addEventListener('drop', e => { if (e.dataTransfer.files.length) otaUploadFile(e.dataTransfer.files[0]); });

      async function otaUploadFile(file) {
        // notify server to start ota
        if (!file) return;
        if (/\.(html?|js|css)$/i.test(file.name)) {
          setStatus("Web pages are built into the firmware - upload the firmware .bin instead", 'err');
          return;
        }
        setStatus("Starting upload: " + file.name + "...");
        let response;
        try {
          response = await fetch('/control?startOTA=' + encodeURIComponent(file.name), {headers: {'X-AdBlocker': '1'}});
        } catch (e) {
          setStatus("Device not reachable", 'err');
          return;
        }
        if (response.ok) {
          // submit file for uploading
          let xhr = new XMLHttpRequest();
          xhr.upload.addEventListener("progress", progressHandler, false);
          xhr.addEventListener("load", completeHandler, false);
          xhr.addEventListener("error", errorHandler, false);
          xhr.addEventListener("abort", abortHandler, false);
          xhr.open("POST", webServer + '/upload');
          xhr.setRequestHeader('X-AdBlocker', '1'); // local change: CSRF guard on the device
          xhr.send(file);
        } else setStatus("Refused: " + ((await response.text()).trim() || response.status + " " + response.statusText), 'err');
      }

      function progressHandler(event) {
        $("#loaded_n_total").textContent = "Uploaded " + event.loaded.toLocaleString() + " of " + event.total.toLocaleString() + " bytes";
        let percent = (event.loaded / event.total) * 100;
        $("#progressOta").value = Math.round(percent);
        setStatus(Math.round(percent) + "% transferred");
        if (event.loaded == event.total) setStatus('Uploaded, waiting for the result...');
      }

      function completeHandler(event) {
        const text = event.target.responseText || 'Done';
        setStatus(text, /fail/i.test(text) || event.target.status >= 400 ? 'err' : 'ok');
        $("#progressOta").value = 0;
      }

      function errorHandler(event) {
        setStatus("Upload failed", 'err');
        $("#progressOta").value = 0;
      }

      function abortHandler(event) {
        setStatus("Upload aborted", 'err');
        $("#progressOta").value = 0;
      }
    </script>
  </body>
</html>
)~";

const char* failPageS_html = R"~(
<!DOCTYPE html>
<html>
  <head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="color-scheme" content="light dark">
    <title>Startup Failure</title>
    <style>
      body{font-family:-apple-system,"Segoe UI",Roboto,Arial,sans-serif;background:#f1f5f9;color:#1e293b;margin:0;padding:1rem}
      .box{max-width:680px;margin:1rem auto;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:1.25rem}
      h2{font-size:1.1rem;color:#991b1b;margin:0 0 1rem;overflow-wrap:anywhere}
      .styled-button{display:inline-block;background:#2563eb;color:#fff;border:0;border-radius:6px;padding:.6rem 1rem;margin:.25rem .3rem .25rem 0;min-height:44px;font-size:.95rem;font-weight:600;line-height:1.6;cursor:pointer;text-decoration:none}
      .styled-button:hover{background:#1d4ed8}
      #appLog{white-space:pre-wrap;overflow-wrap:anywhere;font-family:ui-monospace,Consolas,monospace;font-size:.8rem;background:#0f172a;color:#e2e8f0;border-radius:8px;padding:.75rem;margin-top:1rem;max-height:60vh;overflow:auto}
      #appLog:empty{display:none}
      @media (prefers-color-scheme:dark){body{background:#0f172a;color:#e2e8f0}.box{background:#1e293b;border-color:#334155}h2{color:#fecaca}#appLog{background:#020617}}
    </style>
    <script>
      // local change: the device requires this header on /control (CSRF guard)
      const H = {headers: {'X-AdBlocker': '1'}};
      function msg(text) { document.getElementById('appLog').innerText = text; }
      function getLog() {
        fetch('/control?displayLog=1', H)
        .then(response => response.text())
        .then(logdata => { msg(logdata); })
        .catch(error => msg('Error fetching log: ' + error));
      }
      function resetBlocklist() {
        msg('Resetting blocklist URL to the default list and downloading it (no restart needed)...');
        fetch('/control?zLoad=https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts', H)
        .then(response => response.text()).then(text => { if (text) msg(text); }).catch(() => {});
        setTimeout(() => { window.location.href = '/'; }, 15000);
      }
      function reboot() {
        if (!confirm('Reboot the device now? DNS stops for about 10 seconds.')) return;
        msg('Restarting...');
        fetch('/control?reset=1', H).catch(() => {});
        setTimeout(() => { window.location.href = '/'; }, 8000);
      }
    </script>
  </head>
  <body>
    <div class="box">
    <h2>
)~";

const char* failPageE_html = R"~(
    </h2>
    <button type="button" class="styled-button" onclick="getLog()">Check log</button>
    <button type="button" class="styled-button" onclick="resetBlocklist()">Reset blocklist URL to default</button>
    <button type="button" class="styled-button" onclick="reboot()">Reboot ESP after fix</button>
    <a class="styled-button" href="/web?AdBlocker.htm">Open main page anyway</a>
    <a class="styled-button" href="/web?OTA.htm">OTA Update</a>
    <div id="appLog"></div>
    </div>
  </body>
</html>
)~";
