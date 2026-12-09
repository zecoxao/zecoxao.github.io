// @ts-check

const CUSTOM_ACTION_APPCACHE_REMOVE = "appcache-remove";

/**
 * @typedef {Object} PayloadInfo
 * @property {string} displayTitle
 * @property {string} description
 * @property {string} fileName - path relative to the payloads folder
 * @property {string} author
 * @property {string} projectSource
 * @property {string} binarySource - should be direct download link to the included version, so that you can verify the hashes
 * @property {string} version
 * @property {string[]?} [supportedFirmwares] - optional, these are interpreted as prefixes, so "" would match all, and "4." would match 4.xx, if not set, the payload is assumed to be compatible with all firmwares
 * @property {number?} [toPort] - optional, if the payload should be sent to "127.0.0.1:<port>" instead of loading directly, if specified it'll show up in webkit-only mode too
 * @property {string?} [customAction]
 */

/**
 * @type {PayloadInfo[]}
*/
const payload_map = [
    // { // auto-loaded
    //     displayTitle: "PS5 Payload ELF Loader",
    //     description: "Uses port 9021. Persistent network elf loader",
    //     fileName: "elfldr-ps5.elf",
    //     author: "john-tornblom",
    //     projectSource: "https://github.com/ps5-payload-dev/elfldr",
    //     binarySource: "https://github.com/ps5-payload-dev/elfldr/releases/tag/v0.27",
    //     version: "0.27",
    //     supportedFirmwares: ["1.", "2.", "3.", "4.", "5."]
    // },
    {
        displayTitle: "etaHEN",
        description: "AIO HEN",
        fileName: "etaHEN.elf",
        author: "LightningMods, Buzzer, sleirsgoevy, ChendoChap, astrelsky, illusion, CTN, SiSTR0, Nomadic",
        projectSource: "https://github.com/etaHEN/etaHEN",
        binarySource: "https://github.com/etaHEN/etaHEN/releases/download/2.5B/etaHEN-2.5B.bin",
        version: "2.5b",
        toPort: 9021
    },
	{
        displayTitle: "Lapy Jailbreak Daemon",
        description: "Jailbreak Daemon for Lapy Apps",
        fileName: "lapy_jb_daemon.elf",
        author: "lapy",
        projectSource: "https://github.com/ArkSama/PS5-Lapy-JB-Daemon",
        version: "1.2",
        toPort: 9021
    },
	{
        displayTitle: "alembic",
        description: "FPKG FFPKG FFPFSC converter",
        fileName: "alembic.elf",
        author: "fthdgn-gh",
        projectSource: "https://github.com/fthdgn-gh/Alembic",
		binarySource: "https://github.com/fthdgn-gh/Alembic/releases/tag/v0.3.2",
        version: "0.3.2",
        toPort: 9021
    },
    {
        displayTitle: "ps5-kstuff-ng",
        description: "FPKG enabler",
        fileName: "kstuff.elf",
        author: "sleirsgoevy, john-tornblom, EchoStretch, buzzer-re, BestPig, LightningMods, zecoxao, idlesauce, flatz",
        projectSource: "https://github.com/EchoStretch/kstuff-ng",
        binarySource: "https://github.com/EchoStretch/kstuff-ng/releases/tag/v1.04",
        version: "1.04",
        supportedFirmwares: ["1.","2.","3.", "4.", "5.", "6.", "7.", "8.", "9.", "10."],
        toPort: 9021
    },
    {
        displayTitle: "elf-arsenal",
        description: "all in one tool for payloads",
        fileName: "elf-arsenal.elf",
        author: "Sonic-Iso", 
        projectSource: "https://git.etawen.dev/soniciso/elf-arsenal",
        binarySource: "https://git.etawen.dev/soniciso/elf-arsenal/releases/tag/v1.6.21",
        version: "1.6.21",
        supportedFirmwares: ["1.","2.","3.","4.","5."],
        toPort: 9021
    },
    {
        displayTitle: "OnionHEN",
        description: "AIO HEN. Requires the elfldr on port 9021 to be running.",
        fileName: "OnionHEN.elf",
        author: "aydencharles",
        projectSource: "https://github.com/aydencharles/onionHEN",
        binarySource: "",
        version: "1.0.0-beta2",
        toPort: 9021
    },
    {
        displayTitle: "nexHEN",
        description: "Homebrew enabler.",
        fileName: "nexHEN-PS5.elf",
        author: "ItsJokerZz",
        projectSource: "https://github.com/ItsJokerZz/nexHEN",
        binarySource: "https://github.com/ItsJokerZz/nexHEN/releases/download/v1.00/nexHEN-PS5.elf",
        version: "1.00",
        toPort: 9021
    },
    {
        displayTitle: "PS5 HEN",
        description: "HEN for 3.xx/4.xx",
        fileName: "ps5-hen.elf",
        author: "SpecterDev, f0f, flat_z",
        projectSource: "",
        binarySource: "",
        version: "n/a",
        supportedFirmwares: ["3.", "4."],
        toPort: 9021
    },
    {
        displayTitle: "Byepervisor HEN",
        description: "FPKG enabler",
        fileName: "byepervisor.elf",
        author: "SpecterDev, ChendoChap, flatz, fail0verflow, Znullptr, kiwidog, sleirsgoevy, EchoStretch, LightningMods, BestPig, zecoxao",
        projectSource: "https://github.com/EchoStretch/Byepervisor",
        binarySource: "https://github.com/EchoStretch/Byepervisor/actions/runs/12567456429",
        version: "47a6ae7",
        supportedFirmwares: ["1.00", "1.01", "1.02", "1.12", "1.14", "2.00", "2.20", "2.25", "2.26", "2.30", "2.50", "2.70"],
        toPort: 9021
    },
    {
        displayTitle: "libhijacker game-patch",
        description: "Patches supported games to run at higher framerates, and adds debug menus to certain titles.",
        fileName: "libhijacker-game-patch.v1.160.elf",
        author: "illusion0001, astrelsky",
        projectSource: "https://github.com/illusion0001/libhijacker",
        binarySource: "https://github.com/illusion0001/libhijacker-game-patch/releases/tag/1.160-75ab26a3",
        version: "1.160",
        supportedFirmwares: ["3.", "4."]
    },
    {
        displayTitle: "websrv",
        description: "Custom homebrew loader. Runs on port 8080.",
        fileName: "websrv.elf",
        author: "john-tornblom",
        projectSource: "https://github.com/ps5-payload-dev/websrv",
        binarySource: "https://github.com/ps5-payload-dev/websrv/actions/runs/14318408868",
        version: "0.34",
        toPort: 9021
    },
    {
        displayTitle: "ftpsrv",
        description: "FTP server. Runs on port 2121.",
        fileName: "ftpsrv-ps5.elf",
        author: "john-tornblom",
        projectSource: "https://github.com/ps5-payload-dev/ftpsrv",
        binarySource: "https://github.com/ps5-payload-dev/ftpsrv/releases/tag/v0.20",
        version: "0.20",
        toPort: 9021
    },
    {
        displayTitle: "klogsrv",
        description: "Klog server. Runs on port 3232.",
        fileName: "klogsrv.elf",
        author: "john-tornblom",
        projectSource: "https://github.com/ps5-payload-dev/klogsrv",
        binarySource: "https://github.com/ps5-payload-dev/pacbrew-repo/actions/runs/14012252230",
        version: "0.9",
        toPort: 9021
    },
    {
        displayTitle: "shadowmountplus",
        description: "Mount games has never been easier with shadowmountplus",
        fileName: "shadowmountplus.elf",
        author: "drakmor",
        projectSource: "https://github.com/drakmor/ShadowMountPlus/",
        binarySource: "https://github.com/drakmor/ShadowMountPlus/commit/9655b9d8c757c2b937ccc36a89f0e391d299dcde",
        version: "1.7beta12-7-g9655b9",
        toPort: 9021
    },
    {
        displayTitle: "voidshell",
        description: "AIO tool by VoidWhisper",
        fileName: "voidshell.elf",
        author: "VoidWhisper",
        projectSource: "https://ko-fi.com/s/d90b784d5d",
        binarySource: "https://ko-fi.com/s/d90b784d5d",
        version: "3.0B",
        toPort: 9021
    },
    {
        displayTitle: "ps5debug-NG",
        description: "OpenSource Debugger",
        fileName: "ps5debug-NG_v1.3.3.elf",
        author: "SiSTR0, ctn123, jogolden, OpenSourcereR-dev",
        projectSource: "https://github.com/OpenSourcereR-dev/ps5debug-NG",
        binarySource: "https://github.com/OpenSourcereR-dev/ps5debug-NG/releases/tag/1.3.0",
        version: "1.3.3",
        supportedFirmwares: ["3.", "4.","5."],
        toPort: 9021
    },
    {
        displayTitle: "ps5-backpork",
        description: "Backpork by BestPig, for the best BackPorts",
        fileName: "ps5-backpork.elf",
        author: "MeilleurCochon",
        projectSource: "https://github.com/BestPig/BackPork",
        binarySource: "https://github.com/BestPig/BackPork/releases/download/0.1/ps5-backpork.elf",
        version: "0.1",
        supportedFirmwares: ["1.", "2.", "3.", "4.", "5."],
		toPort: 9021
    },
    {
        displayTitle: "ps5-linux-loader",
        description: "Linux Loader for the PS5 by TheFlow",
        fileName: "ps5-linux-loader.elf",
        author: "TheFlow",
        projectSource: "https://github.com/ps5-linux/ps5-linux-loader/",
        binarySource: "https://github.com/ps5-linux/ps5-linux-loader/releases/tag/v2.3",
        version: "2.5",
		supportedFirmwares: ["3.","4.","5.","6.","7."],
        toPort: 9021
    },
	    {
        displayTitle: "ps5-linux-loader-2xx",
        description: "Linux Loader for the PS5 by TheFlow, Sonic Iso and MassZero",
        fileName: "ps5-linux-loader-2xx.elf",
        author: "TheFlow,SonicIso,MassZero",
        projectSource: "https://github.com/ps5-linux/ps5-linux-loader/",
        binarySource: "https://github.com/ps5-linux/ps5-linux-loader/releases/tag/v2.3",
        version: "2.xx",
		supportedFirmwares: ["2."],
        toPort: 9021
    },
    {
        displayTitle: "Payload Manager",
        description: "Payload manager and autoloader. Web UI on port 8084.",
        fileName: "pldmgr.elf",
        author: "PLK",
        projectSource: "https://github.com/itsPLK/ps5-payload-manager",
        binarySource: "https://github.com/itsPLK/ps5-payload-manager/releases/tag/v0.6.3",
        version: "0.6.5",
		supportedFirmwares: ["2.","3.","4.","5."],
        toPort: 9021
    },
    {
        displayTitle: "WebKit Autoloader",
        description: "Installs the WebKit autoloader app. Web UI on port 18181.",
        fileName: "autoloader.elf",
        author: "PLK",
        projectSource: "",
        binarySource: "",
        version: "0.3.1",
        toPort: 9021
    },
    {
        displayTitle: "gdbsrv",
        description: "GDB server. Runs on port 2159.",
        fileName: "gdbsrv.elf",
        author: "john-tornblom",
        projectSource: "https://github.com/ps5-payload-dev/gdbsrv",
        binarySource: "https://github.com/ps5-payload-dev/pacbrew-repo/actions/runs/13686166926",
        version: "0.5",
        toPort: 9021
    },
    {
        displayTitle: "shsrv",
        description: "Telnet shell server. Runs on port 2323.",
        fileName: "shsrv.elf",
        author: "john-tornblom",
        projectSource: "https://github.com/ps5-payload-dev/shsrv",
        binarySource: "https://github.com/ps5-payload-dev/pacbrew-repo/actions/runs/13686166926",
        version: "0.20",
        toPort: 9021
    },
    {
        displayTitle: "PoorDS4",
        description: "DualShock 4 pad bridge",
        fileName: "poords4.elf",
        author: "ItsBlurf",
        projectSource: "",
        binarySource: "",
        version: "0.1.0-rc38",
        toPort: 9021
    },
    {
        displayTitle: "PS Play",
        description: "Media player and streaming app. Web UI on port 9055.",
        fileName: "psplay.elf",
        author: "MounirHero",
        projectSource: "",
        binarySource: "",
        version: "0.2.1",
        toPort: 9021
    },
    {
        displayTitle: "ps5debug",
        description: "Debugger, open source version by DizzRL",
        fileName: "ps5debug_dizz.elf",
        author: "Dizz, astrelsky, John Tornblom, SiSTR0, golden, idlesauce",
        projectSource: "https://github.com/idlesauce/ps5debug",
        binarySource: "https://github.com/idlesauce/ps5debug/releases/download/v0.0.1/ps5debug.elf",
        version: "0.0.1-r2",
        toPort: 9021
    },
    {
        displayTitle: "ps5-versions",
        description: "Shows kernel build, os and sdk versions",
        fileName: "ps5-versions.elf",
        author: "SiSTRo",
        projectSource: "https://github.com/SiSTR0/ps5-versions",
        binarySource: "https://github.com/SiSTR0/ps5-versions/releases/download/v1.0/ps5-versions.elf",
        version: "1.0",
        supportedFirmwares: ["1.", "2.", "3.", "4."]
    },
    {
        displayTitle: "ps5-remoteplay-get-pin",
        description: "Get Remote Play PIN for offline activated users. Send again to cancel.",
        fileName: "rp-get-pin.elf",
        author: "idlesauce",
        projectSource: "https://github.com/idlesauce/ps5-remoteplay-get-pin",
        binarySource: "https://github.com/idlesauce/ps5-remoteplay-get-pin/releases/tag/v0.1.1",
        version: "0.1.1",
        toPort: 9021
    },
    {
        displayTitle: "Browser appcache remover",
        description: "Deletes for only the current user in webkit-only mode",
        fileName: "",
        author: "Storm21CH, idlesauce",
        projectSource: "https://github.com/Storm21CH/PS5_Browser_appCache_remove",
        binarySource: "",
        version: "1.0",
        customAction: CUSTOM_ACTION_APPCACHE_REMOVE
    },
    {
        displayTitle: "ftpsrv",
        description: "FTP server.",
        fileName: "ftpsrv.elf",
        author: "john-tornblom",
        projectSource: "https://github.com/ps5-payload-dev/ftpsrv",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ftpsrv_v0.22.elf",
        version: "0.22",
        toPort: 9021
    },
    {
        displayTitle: "BFpilot",
        description: "PS5 homebrew payload.",
        fileName: "BFpilot.elf",
        author: "ItsBlurf",
        projectSource: "https://github.com/ItsBlurf/BFpilot",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/BFpilot_v0.4.4.elf",
        version: "0.4.4",
        toPort: 9021
    },
    {
        displayTitle: "CheatRunner",
        description: "Game cheat manager/runner.",
        fileName: "CheatRunner.elf",
        author: "notmaj0r",
        projectSource: "https://github.com/notmaj0r/cheatrunner",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/CheatRunner_v0.18.1.elf",
        version: "0.18.1",
        toPort: 9021
    },
    {
        displayTitle: "LiveShell",
        description: "Interactive shell.",
        fileName: "LiveShell.elf",
        author: "ZiZc3",
        projectSource: "https://github.com/ZiZc3/LiveShell",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/LiveShell_v1.7.0.elf",
        version: "1.7.0",
        toPort: 9021
    },
    {
        displayTitle: "NeoEnabler",
        description: "PS5 homebrew payload.",
        fileName: "NeoEnabler.elf",
        author: "gasb07",
        projectSource: "https://github.com/gasb07/NeoEnabler",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/NeoEnabler_0.7.0.elf",
        version: "0.7.0",
        toPort: 9021
    },
    {
        displayTitle: "PKG-Manager",
        description: "Install and manage PKG packages.",
        fileName: "PKG-Manager.elf",
        author: "itsPLK",
        projectSource: "https://github.com/itsPLK/ps5-pkg-manager",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/PKG-Manager_v1.5.1.elf",
        version: "1.5.1",
        toPort: 9021
    },
    {
        displayTitle: "PS5Save",
        description: "Save data manager.",
        fileName: "PS5Save.elf",
        author: "heni0xyz",
        projectSource: "https://github.com/heni0xyz/PS5Save",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/PS5Save_v4.elf",
        version: "4",
        toPort: 9021
    },
    {
        displayTitle: "PrefBar",
        description: "PS5 homebrew payload.",
        fileName: "PrefBar.elf",
        author: "X1NONs",
        projectSource: "https://github.com/X1NONs/PrefBar",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/PrefBar_v0.3.1.elf",
        version: "0.3.1",
        toPort: 9021
    },
    {
        displayTitle: "WebKit Autoloader Installer",
        description: "Installs the WebKit autoloader.",
        fileName: "WebKit-Autoloader-Installer.elf",
        author: "itsPLK",
        projectSource: "https://github.com/itsPLK/ps5-webkit-autoloader",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/WebKit-Autoloader-Installer_v0.8.4.elf",
        version: "0.8.4",
        toPort: 9021
    },
    {
        displayTitle: "Welcome Hub Activator",
        description: "PS5 homebrew payload.",
        fileName: "WelcomeHubActivator.elf",
        author: "ghost1372",
        projectSource: "https://github.com/ghost1372/WelcomeHubActivator",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/WelcomeHubActivator_v1.2.0.elf",
        version: "1.2.0",
        toPort: 9021
    },
    {
        displayTitle: "ftpsrv (drakmor NG)",
        description: "FTP server (drakmor NG build).",
        fileName: "ftpsrv-drakmor.elf",
        author: "drakmor",
        projectSource: "https://github.com/drakmor/ftpsrv",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ftpsrv-drakmor_1.16-ng-stable.elf",
        version: "1.16-ng-stable",
        toPort: 9021
    },
    {
        displayTitle: "garlic-savemgr",
        description: "Save data manager.",
        fileName: "garlic-savemgr.elf",
        author: "earthonion",
        projectSource: "https://github.com/earthonion/garlic-savemgr",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/garlic-savemgr_v2.0.elf",
        version: "2.0",
        toPort: 9021
    },
    {
        displayTitle: "ps5-kstuff-lite",
        description: "Lightweight kstuff kernel support payload.",
        fileName: "kstuff-lite.elf",
        author: "EchoStretch",
        projectSource: "https://github.com/EchoStretch/kstuff-lite",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/kstuff-lite_v1.11.elf",
        version: "1.11"
    },
    {
        displayTitle: "nanoDNS",
        description: "Small DNS server.",
        fileName: "nanoDNS.elf",
        author: "drakmor",
        projectSource: "https://github.com/drakmor/nanoDNS",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/nanoDNS_0.4.elf",
        version: "0.4",
        toPort: 9021
    },
    {
        displayTitle: "orbit-play",
        description: "Media player.",
        fileName: "orbit-play-ps5.elf",
        author: "saawant12",
        projectSource: "https://github.com/saawant12/orbit-play-ps5",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/orbit-play-ps5_v0.8.1.elf",
        version: "0.8.1",
        toPort: 9021
    },
    {
        displayTitle: "ps-patch-system",
        description: "System patcher.",
        fileName: "ps-patch-system.elf",
        author: "illusionyy",
        projectSource: "https://github.com/illusionyy/ps-patch-system",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps-patch-system_38108724867.elf",
        version: "38108724867",
        toPort: 9021
    },
    {
        displayTitle: "ps4mount",
        description: "Mounts PS4 content.",
        fileName: "ps4mount.elf",
        author: "gasb07",
        projectSource: "https://github.com/gasb07/ps4mount",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps4mount_v0.8.0.elf",
        version: "0.8.0",
        toPort: 9021
    },
    {
        displayTitle: "PS5 App Dumper",
        description: "Dumps installed apps/games.",
        fileName: "ps5-app-dumper.elf",
        author: "EchoStretch",
        projectSource: "https://github.com/EchoStretch/ps5-app-dumper",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-app-dumper_v2.10.elf",
        version: "2.10",
        toPort: 9021
    },
    {
        displayTitle: "PS5 Date/Time Sync",
        description: "Syncs system date and time.",
        fileName: "ps5-date-time-sync.elf",
        author: "kerrdec97",
        projectSource: "https://github.com/kerrdec97/ps5-date-time-sync",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-date-time-sync_v1.0.0.elf",
        version: "1.0.0",
        toPort: 9021
    },
    {
        displayTitle: "PS5 Disk Space Analyzer",
        description: "Analyzes storage usage.",
        fileName: "ps5-disk-space-analyzer.elf",
        author: "igorwojda",
        projectSource: "https://github.com/igorwojda/ps5-disk-space-analyzer",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-disk-space-analyzer_v1.6.1.elf",
        version: "1.6.1",
        toPort: 9021
    },
    {
        displayTitle: "PS5 Dump Forge",
        description: "Dumping toolkit.",
        fileName: "ps5-dump-forge.elf",
        author: "quer3q",
        projectSource: "https://github.com/quer3q/ps5-dump-forge",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-dump-forge_v0.6.1.elf",
        version: "0.6.1",
        toPort: 9021
    },
    {
        displayTitle: "PS5 Exporter",
        description: "Exports data from the console.",
        fileName: "ps5-exporter.elf",
        author: "Marice",
        projectSource: "https://github.com/Marice/ps5-exporter",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-exporter_v0.3.1.elf",
        version: "0.3.1",
        toPort: 9021
    },
    {
        displayTitle: "PS5 Home Assistant",
        description: "Home Assistant integration.",
        fileName: "ps5-homeassistant.elf",
        author: "Marice",
        projectSource: "https://github.com/Marice/ps5-homeassistant",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-homeassistant_v0.3.0.elf",
        version: "0.3.0",
        toPort: 9021
    },
    {
        displayTitle: "PS5 SMB Server",
        description: "SMB file server.",
        fileName: "ps5-smbd.elf",
        author: "Marice",
        projectSource: "https://github.com/Marice/ps5-smbd",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-smbd_v0.3.0.elf",
        version: "0.3.0",
        toPort: 9021
    },
    {
        displayTitle: "Web Browser (Fullscreen)",
        description: "Fullscreen web browser.",
        fileName: "ps5-web-browser-fullscreen.elf",
        author: "owendswang",
        projectSource: "https://github.com/owendswang/ps5-web-browser-fullscreen",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-web-browser-fullscreen_v0.1b.elf",
        version: "0.1b",
        toPort: 9021
    },
    {
        displayTitle: "PS5 Web File Manager",
        description: "Web-based file manager.",
        fileName: "ps5-web-file-manager.elf",
        author: "owendswang",
        projectSource: "https://github.com/owendswang/ps5-web-file-manager",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5-web-file-manager_v1.15.elf",
        version: "1.15",
        toPort: 9021
    },
    {
        displayTitle: "ps5upload",
        description: "Upload files to the console.",
        fileName: "ps5upload.elf",
        author: "phantomptr",
        projectSource: "https://github.com/phantomptr/ps5upload",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/ps5upload_v13.0.22.elf",
        version: "13.0.22",
        toPort: 9021
    },
    {
        displayTitle: "zftpd",
        description: "FTP server.",
        fileName: "zftpd.elf",
        author: "seregonwar",
        projectSource: "https://github.com/seregonwar/zftpd",
        binarySource: "https://github.com/itsPLK/ps5-payloads-mirror/releases/download/payloads-mirror/zftpd_v1.7.1.elf",
        version: "1.7.1",
        toPort: 9021
    }

];
