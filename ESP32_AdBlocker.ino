/*
   ESP32_AdBlocker acts as a DNS Sinkhole by returning 0.0.0.0 for any domain names in its blocked list, 
   else forwards to an external DNS server to resolve IP addresses. This prevents content being retrieved 
   from or sent to blocked domains. Checks generally take <100us.

   To use ESP32_AdBlocker, enter its IP address in place of the DNS server IPs in your router/devices.
   Currently it does not have an IPv6 address and some devices use IPv6 by default, so disable IPv6 DNS on 
   your device / router to force it to use IPv4 DNS.

   Blocklist files can be downloaded from hosting sites and should either be in HOSTS format 
   or Adblock format (only domain name entries processed)

   Based on idea from https://github.com/rubfi/esphole

   s60sc 2020, 2023
*/

#include "appGlobals.h"

void setup() {
  bool res = utilsStartup();
  if (res) {
    // local change: DNS starts even if network setup was incomplete (it binds all interfaces and
    // serves as soon as an IP arrives); only safe mode after repeated crashes skips the app
    appNetworkEvents(); // the device's own lookups use the configured DNS servers from the first IP
    startNetwork();
    if (!safeMode) appSetup();
    getExtIP(); // after DNS is up, it can take seconds
    checkMemory();
  }
  checkAppReady();
}

void loop() {
  // confirm not blocked in setup
  LOG_INF("=============== Total tasks: %u ===============\n", uxTaskGetNumberOfTasks() - 1);
  delay(1000);
  vTaskDelete(NULL); // free 8k ram
}
