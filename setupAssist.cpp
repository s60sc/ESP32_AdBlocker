
// Assist setup for new app installations
// original provided by gemi254
// 
// s60sc 2023, 2026

#include "appGlobals.h"

#if INCLUDE_CERTS

 /*

 To set app as HTTPS server, a server private key and public certificate are required
 Create keys and certificates using openssl tool
 On Windows, paste commands below into a Command Prompt (cmd) window

 Define app to have static IP address, and use this as variable substitution for openssl:
   set APP_IP="192.168.1.135"

 Create app server private key and public certificate:
   openssl req -nodes -x509 -sha256 -newkey rsa:2048 -subj "/CN=%APP_IP%" -addext "subjectAltName=IP:%APP_IP%" -extensions v3_ca -keyout prvtkey.pem -out servercert.pem -days 3660

 View server cert content:
   openssl x509 -in servercert.pem -noout -text

 Use app web page OTA Upload tab to copy servercert.pem and prvtkey.pem into ESP storage.

 Use of HTTPS is controlled on web page by option 'Use HTTPS' under Access Settings / Authentication settings or Edit Config / Network settings
 If the private key or public certificate is not loaded, the Use HTTPS setting is ignored.
 
 Enter `https://static_ip` to access the app from the browser. A security warning will be displayed as the certificate is self signed so untrusted. 
 To trust the certificate it needs to be installed on the device: 
 - open the Chrome settings page.
 - in the Privacy and security panel, expand the Security section, click on Manage certificates.
 - in the Certificate Manager panel, press Manage imported certificates from Windows
 - in the Certificates popup, select the Trusted Root Certification Authorities tab, click the Import... button to launch the Import Wizard.
 - click Next, on the next page, select Browse... All Files and locate the servercert.pem file.
 - click Next, then Finish, then in the Security Warning popup, click on Yes and another popup indicates that the import was successful.

 */

#ifndef CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC
#define CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC 1
#endif

/************************************************************************************************************/

#define PRVTKEY DATA_DIR "/prvtkey" ".pem"
#define SERVERCERT DATA_DIR "/servercert" ".pem"

char* serverCerts[2]; // private key, server key
#define NUM_CERTS 2

void loadCerts() {
  if (useHttps) {
    const char* certFiles[NUM_CERTS] = {PRVTKEY, SERVERCERT};
    for (int i = 0; i < NUM_CERTS; i++) {
      File file;
      if (STORAGE.exists(certFiles[i])) {
        file = STORAGE.open(certFiles[i], FILE_READ);
        if (!file || !file.size()) {
          LOG_WRN("Failed to load file %s", certFiles[i]);
          useHttps = false;
        } else {
          // load contents
          serverCerts[i] = psramFound() ? (char*)ps_malloc(file.size() + 1) : (char*)malloc(file.size() + 1); 
          size_t inBytes = file.read((uint8_t*)serverCerts[i], file.size());
          if (inBytes != file.size()) {
            LOG_WRN("File %s not correctly loaded", certFiles[i]);
            useHttps = false;
          }
        }
        file.close();
      } else {
        LOG_WRN("File %s not found", certFiles[i]);
        useHttps = false;
      }
    }
    if (!useHttps) LOG_WRN("HTTPS not available as server keys not loaded, using HTTP");
  }
}

#endif

/*****************************************************************/

TaskHandle_t checkDataHandle = NULL;
static bool abandonDL = false;

static bool wgetFile(const char* filePath) {
  // download required data file from github repository and store
  bool res = false;
  if (!STORAGE.exists(filePath)) {
    // local change: HTTPS only - a plain HTTP fallback let a MITM plant the web UI's JavaScript
    bool isSecure = true;
    NetworkClientSecure sclient;
    NetworkClient pclient;
    if (!remoteServerConnect(sclient, GITHUB_HOST, HTTPS_PORT, SETASSIST)) return false; // failed to make connection

    char downloadURL[150];
    snprintf(downloadURL, 150, "%s%s", GITHUB_PATH, filePath);
    File f = STORAGE.open(filePath, FILE_WRITE);
    if (f) {
      HTTPClient https;
      if (isSecure) res = https.begin(sclient, GITHUB_HOST, HTTPS_PORT, downloadURL);
      else res = https.begin(pclient, GITHUB_HOST, HTTP_PORT, downloadURL);
      if (res) {
        LOG_INF("Downloading %s from %s over HTTP%s", filePath, downloadURL, isSecure ? "S" : "");
        int httpCode = https.GET();
        int fileSize = 0;
        if (httpCode == HTTP_CODE_OK) {
          fileSize = https.writeToStream(&f);
          if (fileSize <= 0) {
            LOG_WRN("Download failed: writeToStream - %s", https.errorToString(fileSize).c_str());
            httpCode = 0;
          } else LOG_INF("Downloaded %s, size %s", filePath, fmtSize(fileSize));       
        } else LOG_WRN("Download failed, error: %s", https.errorToString(httpCode).c_str());    
        https.end();
        f.close();
        if (httpCode == HTTP_CODE_OK) {
          if (!strcmp(filePath, CONFIG_FILE_PATH)) doRestart("Config file downloaded");
          res = true;
        } else {
          LOG_WRN("HTTP Get failed with code: %d", httpCode);
          STORAGE.remove(filePath);
#ifdef CONFIG_IDF_TARGET_ESP32
          // ESP32 devices may no longer have enough memory for HTTPS connection on this app due to increasing size of arduino-esp32 core memory footprint
          if (httpCode == 301) abandonDL = true;
#endif
        }
      }
    } else LOG_WRN("Open failed: %s", filePath);
    isSecure ? remoteServerClose(sclient) : remoteServerClose(pclient);
  } else res = true;
  return res;
}

static uint32_t lastDataFileTry = 0;

static void checkDataFilesTask(void* parameter) {
  // try and get get each remote file in turn
  bool ok = wgetFile(COMMON_JS_PATH);
  delay(100);
  ok = wgetFile(INDEX_PAGE_PATH) && ok;
  delay(100);
  appDataFiles();
  if (abandonDL) {
    snprintf(startupFailure, SF_LEN, STARTUP_FAIL "Insufficient memory to download /data folder files, OTA files from local folder");
    LOG_WRN("%s", startupFailure);
  } else if (ok) doRestart("Restart after web file download");
  else {
    // local change: no restart loop while GitHub/internet is unreachable; DNS keeps running, retry later
    LOG_WRN("Web file download failed, retry in 5 min");
    lastDataFileTry = millis();
    dataFilesChecked = true; // let startup continue without the web UI files
  }
  checkDataHandle = NULL;
  vTaskDelete(NULL);
}

static bool checkFilePresent(const char* filePath) {
  if (STORAGE.exists(filePath)) {
    // if file exists but is empty, delete it to allow re-download
    File f = STORAGE.open(filePath, FILE_READ);
    size_t fSize = f.size();
    f.close();
    if (!fSize) STORAGE.remove(filePath);
  }
  return STORAGE.exists(filePath);
}

void checkDataFiles() {
  // check if required files have been downloaded
  // local change: called on every status check; after a failed download retry every 5 min
  if (dataFilesChecked && !lastDataFileTry) return;
  if (lastDataFileTry && millis() - lastDataFileTry < 5 * 60 * 1000) return;
  if (abandonDL) dataFilesChecked = true;
  else {
    bool res = true;
    if (!GITHUB_PATH[0]) {
      // local change: pages are compiled in; old copies in /data would only cause confusion
      for (const char* f : {INDEX_PAGE_PATH, COMMON_JS_PATH}) {
        if (STORAGE.exists(f)) {
          STORAGE.remove(f);
          LOG_INF("Removed %s, web pages are built into the firmware", f);
        }
      }
    }
    if (GITHUB_PATH[0]) { 
      res = checkFilePresent(COMMON_JS_PATH);
      if (res) res = checkFilePresent(INDEX_PAGE_PATH);
      if (!res) {
        if (!netIsConnected()) {
          if (netMode == 0 && (WiFi.status() == WL_NO_SSID_AVAIL || WiFi.status() == WL_DISCONNECTED)) LOG_WRN("Need to connect to AP to setup router");
          else snprintf(startupFailure, SF_LEN, STARTUP_FAIL "No internet connection to download files");
        } else if (useSecure && !timeSynchronized) {
          // local change: the HTTPS download needs a valid clock to check the certificate;
          // timeSyncCallback() runs this check again as soon as NTP has synced (seconds)
          static bool told = false;
          if (!told) LOG_INF("Web files missing, download starts when the clock is set");
          told = true;
        } else if (checkDataHandle == NULL) {
          // separate transient download task due to TLS memory usage 
          LOG_INF("Download web files then restart");
          xTaskCreate(&checkDataFilesTask, "checkDataFilesTask", CHECK_STACK_SIZE, NULL, CHECK_PRI, &checkDataHandle);
        }
        if (startupFailure[0]) LOG_WRN("%s", startupFailure);
      } // else no download needed if GITHUB_PATH not defined
    }
    if (res) {
      dataFilesChecked = true;
      lastDataFileTry = 0; // files present (downloaded or uploaded by hand): stop retrying
    }
  }
}

const char* setupPage_html = R"~(
<!doctype html>
<html>
<head>
<meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Application setup</title>
<style>
  body{background-color:#f1f5f9;color:#1e293b;font-family:-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
  .dropdown{position:relative;display:inline-block;width:calc(100%)}
  .dropdown-content{display:none;position:absolute;background-color:#fff;width:100%;box-shadow:0 8px 16px 0 rgba(0,0,0,0.2);z-index:1;overflow:hidden;white-space:nowrap}
  .dropdown-content div,.dropdown-content button{color:black;padding:12px 16px;text-decoration:none;display:flex;justify-content:space-between;align-items:center;width:100%;border:0;background:0;cursor:pointer}
  .dropdown-content div:hover,.dropdown-content button:hover{background-color:#f1f1f1}
  .network-details{display:flex;align-items:center;gap:8px}
  .signal-icon{width:16px;height:16px;background-image:url('data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAGAAAAAQCAMAAADeZIrLAAAAJFBMVEX///8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADHJj5lAAAAC3RSTlMAIjN3iJmqu8zd7vF8pzcAAABsSURBVHja7Y1BCsAwCASNSVo3/v+/BUEiXnIoXkoX5jAQMxTHzK9cVSnvDxwD8bFx8PhZ9q8FmghXBhqA1faxk92PsxvRc2CCCFdhQCbRkLoAQ3q/wWUBqG35ZxtVzW4Ed6LngPyBU2CobdIDQ5oPWI5nCUwAAAAASUVORK5CYII=');background-size:96px 16px;position:absolute;right:16px}
  .wpa-text{position:absolute;right:64px;font-size:.3em}
  .encryption-icon{position:absolute;right:32px;font-size:1em}
  .input{width:calc(100% - 32px);padding:12px 16px;border:1px solid #ccc;border-radius:4px;box-sizing:border-box;display:inline-block}
  .center-button{display:flex;justify-content:center}
  .styled-button{background-color:#2563eb;font-weight:600;color:white;border:0;padding:10px 20px;text-align:center;text-decoration:none;display:inline-block;font-size:16px;margin:4px 2px;cursor:pointer;border-radius:4px}
  .styled-button:hover{background-color:#1d4ed8}
  @media (prefers-color-scheme:dark){body{background-color:#0f172a;color:#e2e8f0}.input{background:#1e293b;color:#e2e8f0;border-color:#475569}.dropdown-content{background-color:#1e293b}.dropdown-content div,.dropdown-content button{color:#e2e8f0}.dropdown-content div:hover,.dropdown-content button:hover{background-color:#334155}}
</style>
</head>
<script>
let ssidList=[];
const H={headers:{'X-AdBlocker':'1'}}; // local change: device rejects requests without it (CSRF guard)

function fetchSSIDs(){
  const ssidSelect=document.getElementById('ST_SSID');
  ssidSelect.placeholder='Loading...';
  const scanButton=document.getElementById('scan-button');
  if(scanButton){scanButton.textContent='Scanning...';scanButton.disabled=true;}

  fetch('/wifi',H).then(response=>response.json()).then(data=>{
    ssidList=data.networks;
    updateDropdown();
    ssidSelect.placeholder='Select SSID from dropdown';
    if(scanButton){scanButton.textContent='Scan';scanButton.disabled=false;}
  }).catch(error=>{console.error('Error fetching SSIDs:',error);
  ssidSelect.placeholder='Select SSID from dropdown';
  if(scanButton){scanButton.textContent='Scan';scanButton.disabled=false;}
  });
}

function updateDropdown(){
  const dropdownContent=document.getElementById('dropdown-content');
  dropdownContent.innerHTML='';
  let longestSSID='';
  ssidList.forEach(network=>{if(network.ssid.length>longestSSID.length){longestSSID=network.ssid;}});
  const tempElement=document.createElement('span');
  tempElement.style.visibility='hidden';
  tempElement.style.whiteSpace='nowrap';
  tempElement.textContent=longestSSID;
  document.body.appendChild(tempElement);
  const dropdownWidth=tempElement.offsetWidth+100;
  document.body.removeChild(tempElement);
  dropdownContent.style.width=`${dropdownWidth}px`;
  ssidList.forEach(network=>{
    let signalStrength;
    if(network.strength>=-65){signalStrength=4;}
    else if(network.strength>=-75){signalStrength=3;}
    else if(network.strength>=-85){signalStrength=2;}
    else if(network.strength>=-95){signalStrength=1;}
    else{signalStrength=0;}
    const div=document.createElement('div');
    const encryptionStatus=network.encryption==='Open'?'🔓':'🔒';
    // local change: SSIDs are chosen by neighbours, insert as text only
    const name=document.createElement('span');name.textContent=network.ssid;
    const details=document.createElement('div');details.className='network-details';
    const enc=document.createElement('span');enc.className='encryption-icon';enc.textContent=encryptionStatus;
    const sig=document.createElement('span');sig.className='signal-icon';sig.style.backgroundPosition=`-${signalStrength*16}px 0`;sig.title='Signal strength';
    details.append(enc,sig);div.append(name,details);
    div.onclick=()=>{document.getElementById('ST_SSID').value=network.ssid;dropdownContent.style.display='none';};
    dropdownContent.appendChild(div);
  });
  const scanButton=document.createElement('button');
  scanButton.id='scan-button';
  scanButton.textContent='Scan';
  scanButton.classList.add('center-button');
  scanButton.onclick=fetchSSIDs;
  dropdownContent.appendChild(scanButton);
}

function toggleDropdown(){
  const dropdownContent=document.getElementById('dropdown-content');
  dropdownContent.style.display=dropdownContent.style.display==='block'?'none':'block';
}

function hideDropdown(event){
  const dropdownContent=document.getElementById('dropdown-content');
  if(!event.target.closest('.dropdown')){dropdownContent.style.display='none';}

}

function Config(){
  if(!window.confirm('This will reboot the device to activate new settings.'))return false;
  // local change: encodeURIComponent so passwords with # + % & survive
  fetch('/control?ST_SSID='+encodeURIComponent(document.getElementById('ST_SSID').value),H).then(r=>{
    console.log(r);
    return fetch('/control?ST_Pass='+encodeURIComponent(document.getElementById('ST_Pass').value),H)}).then(r=>{console.log(r);
    return fetch('/control?save=1',H)}).then(r=>{console.log(r);
    return fetch('/control?reset=1',H)}).then(r=>{console.log(r);
  }).catch(e=>console.log(e));
  return false;
}

window.onload=fetchSSIDs;
document.addEventListener('click',hideDropdown);
</script>
<body>
<br>
<center>
<table border=0>
<tr>
<th colspan=3>Wifi setup..</th>
</tr>
<tr>
<td colspan=3></td>
</tr>
<tr>
<td colspan=3>
<label for=ST_SSID>SSID</label>
<div class=dropdown>
<input id=ST_SSID name=ST_SSID placeholder=Loading... class=input onclick=toggleDropdown() autocomplete=off>
<div id=dropdown-content class=dropdown-content></div>
</div>
</td>
</tr>
<tr>
<td colspan=3>
<label for=ST_Pass>Password</label>
<input id=ST_Pass name=ST_Pass length=64 placeholder="Router password" class=input autocomplete=off>
</td>
</tr>
<tr>
<td colspan=3></td>
</tr>
<tr>
<td colspan=3 align=center>
<button type=button class=styled-button onClick="return Config()">Connect</button>
<button type=button class=styled-button onclick=window.location.reload()>Cancel</button>
</td>
</tr>
</table>
<br /><br /><a href=/web?OTA.htm><button class=styled-button>OTA
Update</button></a>
</center>
</body>
</html>
)~";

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
