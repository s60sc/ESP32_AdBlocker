// Global AdBlocker declarations
//
// dateno1 2026
// s60sc 2022

#pragma once
#include "globals.h"

#if CONFIG_IDF_TARGET_ESP32C3 || CONFIG_IDF_TARGET_ESP32S2
#error "App not compatible with ESP32 C3 or S2 model"
#endif

#define USE_EMBEDDED true // set false for user convenience but less security

#define ALLOW_SPACES false // set true to allow whitespace in configs.txt key values

// Waveshare ESP32-S3-ETH (onboard W5500 over SPI, WS2812 on GPIO21).
// Enable per build with: --build-property "compiler.cpp.extra_flags=-DBOARD_WAVESHARE_S3_ETH"
// Pins are applied when netMode is Ethernet or Eth+AP (default netMode becomes Ethernet).
#ifdef BOARD_WAVESHARE_S3_ETH
#define ETH_CS   14
#define ETH_INT  10
#define ETH_RST  9
#define ETH_SCLK 13
#define ETH_MISO 12
#define ETH_MOSI 11
#define LED_GPIO_NUM 21
#define USE_WS2812
#endif

// web server ports
#define HTTP_PORT 80 // app access
#define HTTPS_PORT 443 // secure app access

/*********************** Fixed defines leave as is ***********************/ 
/** Do not change anything below here unless you know what you are doing **/

#define DEBUG_MEM false // leave as false
#define FLUSH_DELAY 0 // for debugging crashes
#define DBG_ON false // esp debug output
#define DBG_LVL ESP_LOG_ERROR // level if DBG_ON true: ESP_LOG_ERROR, ESP_LOG_WARN, ESP_LOG_INFO, ESP_LOG_DEBUG, ESP_LOG_VERBOSE
#define DOT_MAX 50
#define HOSTNAME_GRP 0
#define USE_IP6 false
#define NEED_PSRAM true
#define MIN_PSRAM 4

#define APP_NAME "ESP32_AdBlocker" // max 15 chars
#define APP_VER "5.1"
#define CFG_VER 13 // to determine if newer data files need to be loaded

#define HTTP_CLIENTS 4 // http, ws, sse, spare
#define MAX_STREAMS 0
#define INDEX_PAGE_PATH DATA_DIR "/AdBlocker" HTML_EXT
#define FILE_NAME_LEN 96
#define IN_FILE_NAME_LEN 128
#define JSON_BUFF_LEN (1024 * 4) // set big enough to hold json string
#define MAX_CONFIGS 70 // > number of entries in configs.txt

#if USE_EMBEDDED
#define GITHUB_PATH ""
#else
#define GITHUB_PATH "/s60sc/ESP32_AdBlocker/main"
#endif
#define CUSTOM_FILE_NAME "/custom" TEXT_EXT
#define CUSTOM_FILE_PATH DATA_DIR CUSTOM_FILE_NAME

#define STORAGE LittleFS // One of LittleFS or SD_MMC
#define RAMSIZE (1024 * 8) 
#define CHUNKSIZE (1024 * 4)
#define MIN_RAM 8 // min object size stored in ram instead of PSRAM default is 4096
#define MAX_RAM 4096 // max object size stored in ram instead of PSRAM default is 4096
#define TLS_HEAP (64 * 1024) // min free heap for TLS session
#define WARN_HEAP (32 * 1024) // low free heap warning
#define WARN_ALLOC (16 * 1024) // low free max allocatable free heap block
#define MAX_ALERT 1024

#define INCLUDE_FTP_HFS false // ftp.cpp (file upload)
#define INCLUDE_SMTP false    // smtp.cpp (email)
#define INCLUDE_MQTT false    // mqtt.cpp
#define INCLUDE_TGRAM false   // telegram.cpp
#define INCLUDE_CERTS false   // setupAssist.cpp (if using app https server)
#if USE_EMBEDDED
#define INCLUDE_WEBDAV false 
#else
#define INCLUDE_WEBDAV true   // webDav.cpp (WebDAV protocol)
#endif

#define IS_ADBLOCKER // for app specific actions in common files

#if CONFIG_IDF_TARGET_ESP32S3 || CONFIG_IDF_TARGET_ESP32P4
#define SERVER_STACK_SIZE (1024 * 8)
#define DS18B20_STACK_SIZE (1024 * 2)
#define STICK_STACK_SIZE (1024 * 4)
#else
#define SERVER_STACK_SIZE (1024 * 4)
#define DS18B20_STACK_SIZE (1024)
#define STICK_STACK_SIZE (1024 * 2)
#endif
#define BATT_STACK_SIZE (1024 * 2)
#define EMAIL_STACK_SIZE (1024 * 6)
#define FS_STACK_SIZE (1024 * 4)
#define LOG_STACK_SIZE (1024 * 3)
#define MQTT_STACK_SIZE (1024 * 4)
#define PING_STACK_SIZE (1024 * 3)
#define SERVO_STACK_SIZE (1024)
#define STATUS_STACK_SIZE (1024 * 12) // scheduled/retry blocklist download runs TLS + snapshot save in this task
#define SUSTAIN_STACK_SIZE (1024 * 4)
#define TGRAM_STACK_SIZE (1024 * 6)
#define TELEM_STACK_SIZE (1024 * 4)
#define UART_STACK_SIZE (1024 * 2)
#define CHECK_STACK_SIZE (1024 * 6)
#define LED_STACK_SIZE (1024 * 2)

// task priorities
#define HTTP_PRI 5
#define TGRAM_PRI 1
#define EMAIL_PRI 1
#define FTP_PRI 1
#define LOG_PRI 1
#define STATUS_PRI 1
#define UART_PRI 1
#define BATT_PRI 1
#define CHECK_PRI 1
#define LED_PRI 1

// Private CA
#define CA_PEM_PATH "/data/CA.pem"   // #define CA_PEM_PATH "/data/CA.pem" // optional extra root store (PEM, multi-cert allowed)
#define CA_PEM_MAX  (64 * 1024)    // sanity cap for CA.pem

// for IPv6 Support
bool resolveAAAA(const char* host, uint8_t out[16]); // true + 16-byte address on success

#define NO_WIFI_SLEEP  // maximise DNS response times

enum class DevStatus : uint8_t { NA, STARTING, FAILURE, DOWNLOAD, READY, OFFLINE, AP_MODE, Count };  // device status shown by LED 

/******************** Function declarations *******************/

// global app specific functions

bool appSetup();
void prepDNS();
void dnsCacheInit(); // allocate DNS cache before blocklist storage
void dnsStats();     // DNS counters to log (System button)
// callbacks from the #ifdef IS_ADBLOCKER hooks in the shared files
bool appSpecificRequestCheck(httpd_req_t* req);                     // webServer.cpp checkAuth()
esp_err_t appSpecificPageHandler(httpd_req_t* req, const char* name); // webServer.cpp, built-in pages
void appNetworkEvents();                                             // .ino, before startNetwork()
extern bool rebindProtect;              // strip private addresses from public names
extern char rebindAllow[IN_FILE_NAME_LEN]; // comma separated domains exempt from rebind check
extern bool safeMode; // set after repeated crashes, the app is then not started
void setLamp(DevStatus s);
void setLamp(DevStatus s, Brightness b);

/******************** Added for More Functions *******************/
/* ---------- AdBlocker DNS result contract ----------
 * Shared between appSpecific.cpp (blocklist decision)
 * and externalDNS.cpp (reply construction).
 * The numeric order MUST stay: blocked < resolved < nxdomain < servfail,
 * logs print this value directly.*/
enum DnsResult : uint8_t {
  DNS_BLOCKED  = 0,  // name matched blocklist        -> reply A 0.0.0.0
  DNS_RESOLVED = 1,  // upstream returned an address  -> reply A <ip>
  DNS_NXDOMAIN = 2,  // upstream RCODE 3 (no name)    -> reply RCODE 3
  DNS_SERVFAIL = 3,  // timeout / RCODE 2,4,5         -> reply RCODE 2
  DNS_NODATA   = 4   // upstream RCODE 0, 0 answers   -> reply RCODE 0, ancount 0
};

bool isDomainBlocked(const char* domainName, bool* pausedHit = nullptr); // Normalizes name (incl. www.) and checks blocklist (thread-safe); pausedHit: listed but pause active
bool blockingPaused(); // local change: timed pause active
DnsResult checkBlocklist(const char* domainName, IPAddress& retIP); // Returns BLOCKED (retIP=0.0.0.0) or RESOLVED (not in list)
DnsResult resolveDomainStatus(const char* domainName, IPAddress& retIP); // Synchronous upstream UDP resolve (web UI): RESOLVED, NXDOMAIN, NODATA, or SERVFAIL
IPAddress resolveDomain(const char* domainName); // Legacy wrapper: returns IP or 0.0.0.0 on any failure

/******************** Global app declarations *******************/

extern const char* appConfig;

extern int lampPin;
extern int lampType;
extern int lampActiveHi;
extern uint8_t lampLevel;

