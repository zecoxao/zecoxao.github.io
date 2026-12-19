/* GamerReady i18n: language auto-detection + strings for the host UI.
   Detection order: ?lang=xx URL param -> localStorage("gr_lang") ->
   navigator.language (region stripped) -> English.
   Classic script (works on the old PS4 WebKit). ES5 syntax on purpose. */
(function (w) {
  "use strict";

  var LANGS = {
    en: {
      name: "English",
      fw: "Firmware", support: "Support", status: "Status", cache: "Cache",
      language: "Language",
      detecting: "detecting...", detecting_fw: "detecting firmware...",
      not_ps4: "Not a PS4",
      supported: "Supported", not_supported: "Not supported",
      cache_cached: "cached -- offline ready",
      cache_unavailable: "cache unavailable -- reconnect and reload",
      cache_updated: "update downloaded",
      cache_downloading: "caching for offline...",
      cache_progress: "caching {n}%",
      cache_checking: "checking cache...",
      cache_unsupported: "offline caching not supported",
      update_ready: "Update Ready", cache_updated_title: "Cache Updated",
      reload_page: "Reload Page",
      unsupported_fw: "Unsupported firmware",
      unsupported_title: "Unsupported ({fw})",
      run_anyway: "Run Anyway",
      ready: "Ready",
      choose_payload: "Choose Payload (Press X)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Loading jailbreak...",
      restart_console: "Restart your console",
      jb_success: "Jailbreak Successful",
      jb_failed: "Jailbreak failed -- restart your console and try again",
      loader_error: "Loader files unavailable. Reconnect Wi-Fi and reload index.html to refresh the cache."
    },
    es: {
      name: "Español",
      fw: "Firmware", support: "Compatibilidad", status: "Estado", cache: "Caché",
      language: "Idioma",
      detecting: "detectando...", detecting_fw: "detectando firmware...",
      not_ps4: "No es una PS4",
      supported: "Compatible", not_supported: "No compatible",
      cache_cached: "en caché -- listo sin conexión",
      cache_unavailable: "caché no disponible -- reconéctate y recarga",
      cache_updated: "actualización descargada",
      cache_downloading: "guardando en caché...",
      cache_progress: "guardando {n}%",
      cache_checking: "comprobando caché...",
      cache_unsupported: "caché sin conexión no disponible",
      update_ready: "Actualización lista", cache_updated_title: "Caché actualizada",
      reload_page: "Recargar página",
      unsupported_fw: "Firmware no compatible",
      unsupported_title: "No compatible ({fw})",
      run_anyway: "Ejecutar de todos modos",
      ready: "Listo",
      choose_payload: "Elige payload (pulsa X)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Cargando jailbreak...",
      restart_console: "Reinicia tu consola",
      jb_success: "Jailbreak exitoso",
      jb_failed: "Jailbreak fallido -- reinicia la consola e inténtalo de nuevo",
      loader_error: "Archivos no disponibles. Reconéctate al Wi-Fi y recarga index.html para actualizar la caché."
    },
    "pt-br": {
      name: "Português (Brasil)",
      fw: "Firmware", support: "Suporte", status: "Status", cache: "Cache",
      language: "Idioma",
      detecting: "detectando...", detecting_fw: "detectando firmware...",
      not_ps4: "Não é um PS4",
      supported: "Suportado", not_supported: "Não suportado",
      cache_cached: "em cache -- pronto offline",
      cache_unavailable: "cache indisponível -- reconecte e recarregue",
      cache_updated: "atualização baixada",
      cache_downloading: "salvando em cache...",
      cache_progress: "salvando {n}%",
      cache_checking: "verificando cache...",
      cache_unsupported: "cache offline não suportado",
      update_ready: "Atualização pronta", cache_updated_title: "Cache atualizado",
      reload_page: "Recarregar página",
      unsupported_fw: "Firmware não suportado",
      unsupported_title: "Não suportado ({fw})",
      run_anyway: "Executar mesmo assim",
      ready: "Pronto",
      choose_payload: "Escolha o payload (aperte X)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Carregando jailbreak...",
      restart_console: "Reinicie seu console",
      jb_success: "Jailbreak bem-sucedido",
      jb_failed: "Jailbreak falhou -- reinicie o console e tente novamente",
      loader_error: "Arquivos indisponíveis. Reconecte o Wi-Fi e recarregue index.html para atualizar o cache."
    },
    fr: {
      name: "Français",
      fw: "Firmware", support: "Compatibilité", status: "État", cache: "Cache",
      language: "Langue",
      detecting: "détection...", detecting_fw: "détection du firmware...",
      not_ps4: "Pas une PS4",
      supported: "Pris en charge", not_supported: "Non pris en charge",
      cache_cached: "en cache -- prêt hors ligne",
      cache_unavailable: "cache indisponible -- reconnectez-vous et rechargez",
      cache_updated: "mise à jour téléchargée",
      cache_downloading: "mise en cache...",
      cache_progress: "mise en cache {n}%",
      cache_checking: "vérification du cache...",
      cache_unsupported: "cache hors ligne non pris en charge",
      update_ready: "Mise à jour prête", cache_updated_title: "Cache mis à jour",
      reload_page: "Recharger la page",
      unsupported_fw: "Firmware non pris en charge",
      unsupported_title: "Non pris en charge ({fw})",
      run_anyway: "Lancer quand même",
      ready: "Prêt",
      choose_payload: "Choisir le payload (appuyez sur X)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Chargement du jailbreak...",
      restart_console: "Redémarrez votre console",
      jb_success: "Jailbreak réussi",
      jb_failed: "Échec du jailbreak -- redémarrez la console et réessayez",
      loader_error: "Fichiers indisponibles. Reconnectez le Wi-Fi et rechargez index.html pour actualiser le cache."
    },
    de: {
      name: "Deutsch",
      fw: "Firmware", support: "Unterstützung", status: "Status", cache: "Cache",
      language: "Sprache",
      detecting: "wird erkannt...", detecting_fw: "Firmware wird erkannt...",
      not_ps4: "Keine PS4",
      supported: "Unterstützt", not_supported: "Nicht unterstützt",
      cache_cached: "zwischengespeichert -- offline bereit",
      cache_unavailable: "Cache nicht verfügbar -- neu verbinden und neu laden",
      cache_updated: "Update heruntergeladen",
      cache_downloading: "wird zwischengespeichert...",
      cache_progress: "wird zwischengespeichert {n}%",
      cache_checking: "Cache wird geprüft...",
      cache_unsupported: "Offline-Cache nicht unterstützt",
      update_ready: "Update bereit", cache_updated_title: "Cache aktualisiert",
      reload_page: "Seite neu laden",
      unsupported_fw: "Firmware nicht unterstützt",
      unsupported_title: "Nicht unterstützt ({fw})",
      run_anyway: "Trotzdem starten",
      ready: "Bereit",
      choose_payload: "Payload wählen (X drücken)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Jailbreak wird geladen...",
      restart_console: "Starte deine Konsole neu",
      jb_success: "Jailbreak erfolgreich",
      jb_failed: "Jailbreak fehlgeschlagen -- Konsole neu starten und erneut versuchen",
      loader_error: "Loader-Dateien nicht verfügbar. WLAN neu verbinden und index.html neu laden, um den Cache zu aktualisieren."
    },
    it: {
      name: "Italiano",
      fw: "Firmware", support: "Supporto", status: "Stato", cache: "Cache",
      language: "Lingua",
      detecting: "rilevamento...", detecting_fw: "rilevamento firmware...",
      not_ps4: "Non è una PS4",
      supported: "Supportato", not_supported: "Non supportato",
      cache_cached: "in cache -- pronto offline",
      cache_unavailable: "cache non disponibile -- riconnetti e ricarica",
      cache_updated: "aggiornamento scaricato",
      cache_downloading: "salvataggio in cache...",
      cache_progress: "salvataggio {n}%",
      cache_checking: "verifica cache...",
      cache_unsupported: "cache offline non supportata",
      update_ready: "Aggiornamento pronto", cache_updated_title: "Cache aggiornata",
      reload_page: "Ricarica pagina",
      unsupported_fw: "Firmware non supportato",
      unsupported_title: "Non supportato ({fw})",
      run_anyway: "Esegui comunque",
      ready: "Pronto",
      choose_payload: "Scegli il payload (premi X)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Caricamento jailbreak...",
      restart_console: "Riavvia la tua console",
      jb_success: "Jailbreak riuscito",
      jb_failed: "Jailbreak non riuscito -- riavvia la console e riprova",
      loader_error: "File del loader non disponibili. Riconnetti il Wi-Fi e ricarica index.html per aggiornare la cache."
    },
    ja: {
      name: "日本語",
      fw: "ファームウェア", support: "対応", status: "状態", cache: "キャッシュ",
      language: "言語",
      detecting: "検出中...", detecting_fw: "ファームウェアを検出中...",
      not_ps4: "PS4ではありません",
      supported: "対応", not_supported: "非対応",
      cache_cached: "キャッシュ済み -- オフライン利用可",
      cache_unavailable: "キャッシュ利用不可 -- 再接続して再読み込み",
      cache_updated: "更新をダウンロードしました",
      cache_downloading: "キャッシュ中...",
      cache_progress: "キャッシュ中 {n}%",
      cache_checking: "キャッシュを確認中...",
      cache_unsupported: "オフラインキャッシュ非対応",
      update_ready: "更新の準備完了", cache_updated_title: "キャッシュ更新完了",
      reload_page: "ページを再読み込み",
      unsupported_fw: "非対応のファームウェア",
      unsupported_title: "非対応 ({fw})",
      run_anyway: "とにかく実行",
      ready: "準備完了",
      choose_payload: "ペイロードを選択 (Xボタン)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "ジェイルブレイクを読み込み中...",
      restart_console: "コンソールを再起動してください",
      jb_success: "ジェイルブレイク成功",
      jb_failed: "ジェイルブレイク失敗 -- コンソールを再起動してもう一度試してください",
      loader_error: "ローダーファイルを取得できません。Wi-Fiに再接続し、index.html を再読み込みしてキャッシュを更新してください。"
    },
    "zh-cn": {
      name: "中文",
      fw: "固件", support: "支持", status: "状态", cache: "缓存",
      language: "语言",
      detecting: "检测中...", detecting_fw: "正在检测固件...",
      not_ps4: "不是 PS4",
      supported: "已支持", not_supported: "不支持",
      cache_cached: "已缓存 -- 可离线使用",
      cache_unavailable: "缓存不可用 -- 请重新连接并刷新",
      cache_updated: "更新已下载",
      cache_downloading: "正在缓存...",
      cache_progress: "正在缓存 {n}%",
      cache_checking: "正在检查缓存...",
      cache_unsupported: "不支持离线缓存",
      update_ready: "更新就绪", cache_updated_title: "缓存已更新",
      reload_page: "重新加载页面",
      unsupported_fw: "不支持的固件",
      unsupported_title: "不支持 ({fw})",
      run_anyway: "仍然运行",
      ready: "就绪",
      choose_payload: "选择载荷 (按 X 键)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "正在加载越狱...",
      restart_console: "请重启你的主机",
      jb_success: "越狱成功",
      jb_failed: "越狱失败 -- 请重启主机后重试",
      loader_error: "加载文件不可用。请重新连接 Wi-Fi 并刷新 index.html 以更新缓存。"
    },
    ru: {
      name: "Русский",
      fw: "Прошивка", support: "Поддержка", status: "Статус", cache: "Кэш",
      language: "Язык",
      detecting: "определение...", detecting_fw: "определение прошивки...",
      not_ps4: "Это не PS4",
      supported: "Поддерживается", not_supported: "Не поддерживается",
      cache_cached: "в кэше -- готово офлайн",
      cache_unavailable: "кэш недоступен -- переподключитесь и обновите",
      cache_updated: "обновление загружено",
      cache_downloading: "кэширование...",
      cache_progress: "кэширование {n}%",
      cache_checking: "проверка кэша...",
      cache_unsupported: "офлайн-кэш не поддерживается",
      update_ready: "Обновление готово", cache_updated_title: "Кэш обновлён",
      reload_page: "Перезагрузить страницу",
      unsupported_fw: "Прошивка не поддерживается",
      unsupported_title: "Не поддерживается ({fw})",
      run_anyway: "Всё равно запустить",
      ready: "Готово",
      choose_payload: "Выберите пейлоад (нажмите X)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Загрузка джейлбрейка...",
      restart_console: "Перезагрузите консоль",
      jb_success: "Джейлбрейк выполнен",
      jb_failed: "Джейлбрейк не удался -- перезагрузите консоль и попробуйте снова",
      loader_error: "Файлы загрузчика недоступны. Переподключитесь к Wi-Fi и обновите index.html для обновления кэша."
    },
    ar: {
      name: "العربية",
      fw: "البرنامج الثابت", support: "الدعم", status: "الحالة", cache: "الذاكرة المؤقتة",
      language: "اللغة",
      detecting: "جارٍ الكشف...", detecting_fw: "جارٍ كشف البرنامج الثابت...",
      not_ps4: "ليس جهاز PS4",
      supported: "مدعوم", not_supported: "غير مدعوم",
      cache_cached: "تم التخزين المؤقت -- جاهز دون اتصال",
      cache_unavailable: "الذاكرة المؤقتة غير متاحة -- أعد الاتصال وأعد التحميل",
      cache_updated: "تم تنزيل التحديث",
      cache_downloading: "جارٍ التخزين المؤقت...",
      cache_progress: "جارٍ التخزين المؤقت {n}%",
      cache_checking: "جارٍ فحص الذاكرة المؤقتة...",
      cache_unsupported: "العمل دون اتصال غير مدعوم",
      update_ready: "التحديث جاهز", cache_updated_title: "تم تحديث الذاكرة المؤقتة",
      reload_page: "إعادة تحميل الصفحة",
      unsupported_fw: "برنامج ثابت غير مدعوم",
      unsupported_title: "غير مدعوم ({fw})",
      run_anyway: "تشغيل على أي حال",
      ready: "جاهز",
      choose_payload: "اختر الحمولة (اضغط X)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "جارٍ تحميل الجيلبريك...",
      restart_console: "أعد تشغيل جهازك",
      jb_success: "نجح الجيلبريك",
      jb_failed: "فشل الجيلبريك -- أعد تشغيل الجهاز وحاول مرة أخرى",
      loader_error: "ملفات التحميل غير متاحة. أعد الاتصال بـ Wi-Fi وأعد تحميل index.html لتحديث الذاكرة المؤقتة."
    },
    tr: {
      name: "Türkçe",
      fw: "Üretici yazılımı", support: "Destek", status: "Durum", cache: "Önbellek",
      language: "Dil",
      detecting: "algılanıyor...", detecting_fw: "üretici yazılımı algılanıyor...",
      not_ps4: "PS4 değil",
      supported: "Destekleniyor", not_supported: "Desteklenmiyor",
      cache_cached: "önbelleğe alındı -- çevrimdışı hazır",
      cache_unavailable: "önbellek kullanılamıyor -- yeniden bağlanıp yenileyin",
      cache_updated: "güncelleme indirildi",
      cache_downloading: "önbelleğe alınıyor...",
      cache_progress: "önbelleğe alınıyor {n}%",
      cache_checking: "önbellek kontrol ediliyor...",
      cache_unsupported: "çevrimdışı önbellek desteklenmiyor",
      update_ready: "Güncelleme hazır", cache_updated_title: "Önbellek güncellendi",
      reload_page: "Sayfayı yenile",
      unsupported_fw: "Desteklenmeyen üretici yazılımı",
      unsupported_title: "Desteklenmiyor ({fw})",
      run_anyway: "Yine de çalıştır",
      ready: "Hazır",
      choose_payload: "Yük seçin (X tuşu)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Jailbreak yükleniyor...",
      restart_console: "Konsolunuzu yeniden başlatın",
      jb_success: "Jailbreak başarılı",
      jb_failed: "Jailbreak başarısız -- konsolu yeniden başlatıp tekrar deneyin",
      loader_error: "Yükleyici dosyaları kullanılamıyor. Wi-Fi'ye yeniden bağlanın ve önbelleği güncellemek için index.html'yi yenileyin."
    },
    idn: {
      name: "Bahasa Indonesia",
      fw: "Firmware", support: "Dukungan", status: "Status", cache: "Cache",
      language: "Bahasa",
      detecting: "mendeteksi...", detecting_fw: "mendeteksi firmware...",
      not_ps4: "Bukan PS4",
      supported: "Didukung", not_supported: "Tidak didukung",
      cache_cached: "tersimpan -- siap offline",
      cache_unavailable: "cache tidak tersedia -- sambungkan ulang dan muat ulang",
      cache_updated: "pembaruan diunduh",
      cache_downloading: "menyimpan ke cache...",
      cache_progress: "menyimpan {n}%",
      cache_checking: "memeriksa cache...",
      cache_unsupported: "cache offline tidak didukung",
      update_ready: "Pembaruan siap", cache_updated_title: "Cache diperbarui",
      reload_page: "Muat ulang halaman",
      unsupported_fw: "Firmware tidak didukung",
      unsupported_title: "Tidak didukung ({fw})",
      run_anyway: "Tetap jalankan",
      ready: "Siap",
      choose_payload: "Pilih payload (tekan X)",
      goldhen: "GoldHEN", hen: "HEN",
      loading: "Memuat jailbreak...",
      restart_console: "Mulai ulang konsol Anda",
      jb_success: "Jailbreak berhasil",
      jb_failed: "Jailbreak gagal -- mulai ulang konsol dan coba lagi",
      loader_error: "File pemuat tidak tersedia. Sambungkan ulang Wi-Fi dan muat ulang index.html untuk memperbarui cache."
    }
  };

  var RTL = { ar: 1 };

  function normalize(code) {
    if (!code) return null;
    code = String(code).toLowerCase().replace("_", "-");
    if (LANGS[code]) return code;
    var base = code.split("-")[0];
    if (base === "zh") return "zh-cn";           /* zh-Hans / zh-TW -> zh-cn */
    if (base === "pt") return "pt-br";
    if (base === "id") return "idn";             /* ISO 639 "id" -> our "idn" key */
    if (LANGS[base]) return base;
    return null;
  }

  function detect() {
    try {
      var q = (w.location.search || "").match(/[?&]lang=([a-z-]+)/i);
      if (q && normalize(q[1])) return normalize(q[1]);
    } catch (e1) {}
    try {
      var stored = w.localStorage && w.localStorage.getItem("gr_lang");
      if (stored && LANGS[stored]) return stored;
    } catch (e2) {}
    try {
      var nav = (navigator.language || navigator.userLanguage || "");
      if (normalize(nav)) return normalize(nav);
    } catch (e3) {}
    return "en";
  }

  function t(key, vars) {
    var dict = LANGS[w.grLang] || LANGS.en;
    var s = dict[key] != null ? dict[key] : (LANGS.en[key] != null ? LANGS.en[key] : key);
    if (vars) {
      for (var k in vars) {
        if (Object.prototype.hasOwnProperty.call(vars, k))
          s = s.replace("{" + k + "}", vars[k]);
      }
    }
    return s;
  }

  function apply() {
    var dict = LANGS[w.grLang] || LANGS.en;
    var els = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < els.length; i++) {
      var key = els[i].getAttribute("data-i18n");
      if (dict[key] != null) els[i].textContent = dict[key];
    }
    var titleEls = document.querySelectorAll("[data-i18n-title]");
    for (var j = 0; j < titleEls.length; j++) {
      var tkey = titleEls[j].getAttribute("data-i18n-title");
      if (dict[tkey] != null) titleEls[j].title = dict[tkey];
    }
    try {
      document.documentElement.lang = w.grLang;
      document.documentElement.dir = RTL[w.grLang] ? "rtl" : "ltr";
    } catch (e4) {}
    var sel = document.getElementById("lang-sel");
    if (sel) sel.value = w.grLang;
  }

  function setLang(code) {
    if (!LANGS[code]) return;
    w.grLang = code;
    try { w.localStorage && w.localStorage.setItem("gr_lang", code); } catch (e5) {}
    apply();
    try { if (typeof w.grOnLangChange === "function") w.grOnLangChange(); } catch (e6) {}
  }

  function fillSelect(sel) {
    if (!sel) return;
    sel.innerHTML = "";
    for (var code in LANGS) {
      if (!Object.prototype.hasOwnProperty.call(LANGS, code)) continue;
      var opt = document.createElement("option");
      opt.value = code;
      opt.textContent = LANGS[code].name;
      if (code === w.grLang) opt.selected = true;
      sel.appendChild(opt);
    }
    sel.onchange = function () { setLang(sel.value); };
  }

  w.grLangs = LANGS;
  w.grLang = detect();
  w.grT = t;
  w.grApply = apply;
  w.grSetLang = setLang;
  w.grFillLangSelect = fillSelect;
  w.grIsRtl = function () { return !!RTL[w.grLang]; };
})(window);
