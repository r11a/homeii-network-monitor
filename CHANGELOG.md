# Changelog

## 9.5.1 · HOMEII NETWORK MONITOR PRO

- בדיקת PoE חד־פעמית למנהל בפורט Alta פנוי. לפני הבדיקה מתבצעת קריאה חוזרת של ההספק. המתג מתזמן את חזרת ההזנה ומדווח על משך ההמתנה. מדיניות שליטה קיימת מקבלת קדימות.

## 9.5.0 · HOMEII NETWORK MONITOR PRO

- מפת הרשת מציגה יכולות מקומיות של Aruba ו־Instant On לפי מקור המדידה. נוספו זיהוי מק״טים וקישור לנתוני פורט של נקודת גישה עם שכן LLDP ישיר ויחיד.
- במתגים תומכים אפשר לראות בנפרד את מצב הקישור, ההגדרה המנהלית, מצב הזנת PoE וההספק המדווח. תקלת חיבור בפורט נדרש שהושבת מסומנת בהתאם.
- נקודות Aruba Instant עם AI-AP-MIB מציגות גם רעש רקע כשהוא נמדד.
- שליטה מקומית אופציונלית בפורטי קצה מורשים במפת הרשת. הפעלה וכיבוי של פורט או PoE ב־Aruba CX ובקרת PoE כולל אתחול במתגי Alta נתמכים. הפעולה דורשת מנהל ואישור חד־פעמי ומתועדת ביומן הביקורת.

## 9.4.0 · HOMEII NETWORK MONITOR PRO

- מדדי השהיה ואובדן מנות חסרים מקובצים תחת הניתוק המתאים. פרטי המדדים, הבעלות וההיסטוריה נשמרים.
- שינויי IP כוללים מצב אימות, מספר תצפיות והתאמה אחרונה. מעקב אוטומטי שהופעל מראש דורש כעת התאמה חוזרת לכתובת MAC רשומה.
- לחיצה על חיווי הניטור מציגה את עדכניות הבדיקות, יומן התקלות, איסוף המדדים ומקורות הניטור הפעילים.

## 9.3.1 · HOMEII NETWORK MONITOR PRO

- אפשר לחבר את האינטגרציה במפתח קריאה נפרד ולבטלו בלי להחליף מפתח קיים. תואם לאינטגרציה 9.3.0.

## 9.3.0 · HOMEII NETWORK MONITOR PRO

- סיכום 5GHz חד־פעמי בשעה מקומית והתראה לאפליקציית Home Assistant רק כשנפתחת המלצה מתמשכת חדשה.
- חיישן ב־Home Assistant מציג את תוצאות שתי נקודות הגישה או יותר, כולל מצב איסוף, חוסר נתונים וזמן הסיכום.
- ההגדרה אופציונלית ועצמאית מסף ההתראות הכללי. נדרש עדכון של התוסף ושל האינטגרציה. אין שינוי אוטומטי בערוצים.

## 9.2.0 · HOMEII NETWORK MONITOR PRO

- גרף מקומי לכל נקודת גישה ולכל תדר, עם השוואת ערוצים לאורך יממה, שבוע או 30 יום.
- התראה על יתרון עקבי לאותו ערוץ בסריקות לאורך יממה לפחות, עם מניעת כפילויות וסגירה כשהיתרון נעלם.
- השדרוג שומר את הסריקה האחרונה ואת התזמון הקיים. הערוצים נשארים בשליטת המשתמש.

## 9.1.1 · HOMEII NETWORK MONITOR PRO

- סינון ערוצי DFS גם כאשר קושחת נקודת הגישה משמיטה את הסימון, כולל בסריקות שכבר נשמרו.
- מניעת המלצות חופפות לשתי נקודות גישה באותו אתר. סימון מפורש של רעש הרקע ושל מצבים שבהם אין יתרון ברור למעבר.

## 9.1.0 · HOMEII NETWORK MONITOR PRO

- סריקת RF מקומית לנקודות גישה נתמכות של Alta מתוך מסך Wi-Fi, עם אימות טביעת SSH לכל התקן.
- השוואת חפיפה לפי רוחב הערוץ ועוצמת השידורים בכל תדר. המלצות בלבד, ללא שינוי של ערוץ או הגדרות הרדיו.
- אפשרות לסריקה מחזורית כל שש שעות בנפרד לכל נקודה. מידע חלקי או ישן מסומן במפורש.

## 9.0.1 · HOMEII NETWORK MONITOR PRO

- הפרדה ברורה בין הערוץ לתדר במסך עברי, כולל תצוגה בטלפון.
- כשנמדדות השמטות בתדר מסוים, ניתן לעבור ישירות למכשיר עם הקצב הגבוה ביותר ולבדוק מגמה לכל תדר בשחזור. פרטי המכשיר מוצגים במדידה החיה בלבד.

## 9.0.0 · HOMEII NETWORK MONITOR PRO

- מפת רשת עם מסלול לנקודת הגישה, מצב הפורט, הספק PoE וניצול התדרים.
- מסך Wi-Fi מציג ערוצים, מגמות עומס, חציון קליטה, לקוחות עם אות חלש והמלצות בדיקה לפי הנתונים הזמינים.
- שחזור מקומי של אירועי רשת לפי התקן ופורט, עם מעבר בין מדידות והשוואה של הספק, קישור ותדרים. ההקלטה מתחילה אחרי העדכון ונשמרת עד 24 שעות.

## 8.0.7 · HOMEII NETWORK MONITOR PRO

- שמירה מפורשת של שם התצוגה ב־Zabbix בכל שינוי כתובת, גם במעבר אוטומטי.
- כשמטמון ה־ARP ריק לאחר הפעלה מחדש, אישור ידני בודק שוב את הכתובת המוצעת ומחייב התאמת MAC לפני העדכון.

## 8.0.6 · HOMEII NETWORK MONITOR PRO

- בהגדרות ההתראות ניתן להפעיל המשך ניטור אוטומטי לשינויי IP חדשים של התקנים מנוהלים. נדרשים MAC רשום וייחודי, כתובת פנויה במלאי ומענה ברשת המקומית. שינויים שכבר ממתינים לאישור נשארים לבדיקה ידנית.
- בסרגל העליון ובהיסטוריית הכתובות מופיעים שם ההתקן והכתובות לפני העדכון ואחריו.
- שינוי כתובת מאומת של מתג Alta שומר את מפתח ה־PoE ואת טביעת שרת ה־SSH המקורית.

## 8.0.5 · HOMEII NETWORK MONITOR PRO

- לשונית PoE במסך הרשת מציגה הספק לכל פורט, הספק כולל ויתרת תקציב לפי המדידות הזמינות. בחירת פורט פותחת את פרטי החיבור במפה.
- במתגי Alta Labs מדגמי S8-POE, S16-POE ו־S24-POE אפשר לחבר קריאת PoE מקומית ב־SSH לצד SNMP. ההפעלה ידנית ומחייבת אימות טביעת המתג והוספת מפתח ציבורי ב־Alta. מפתח באתר Alta מקנה הרשאות ניהול מלאות לציוד באתר.
- השדרוג שומר על השמות ועל הגדרות הניטור הקיימות. יש לגבות את התוסף לפני השדרוג.

## 8.0.4 · HOMEII NETWORK MONITOR PRO

- מסך **רשת** למנהלים מציג מפה אינטראקטיבית של מתגים, פורטים ונקודות גישה. בחירת רכיב פותחת תעבורה, מהירות קישור, לקוחות והתראות לפי המדידות הזמינות.
- זיהוי ציוד Aruba ו־Alta Labs וניטור מקומי באמצעות SNMP. אפשר להפעיל את האיסוף בכרטיס התקן או בעריכה מרוכזת. בציוד Alta Labs אפשר לבחור פרופיל SNMPv3 עם סיסמה אחת.
- חיפוש לפי שם, יצרן, IP או MAC וסינון לפי פורט, נקודת גישה, תדר וקליטה חלשה. המפה מבדילה בין שכני LLDP לבין כתובות שנלמדו דרך המתג.
- עדכון במקום להתקנות 8.x. יש לגבות את התוסף לפני השדרוג. הניטור המפורט דורש הגדרת גישת קריאה מקומית ותלוי בנתונים שהציוד מדווח.

## 8.0.3 · HOMEII NETWORK MONITOR PRO

- ניתוקים ושינויי IP מופיעים בסרגל העליון עם אייקון ומספר. לחיצה מציגה פרטים בלי לעזוב את המסך, עם קישור להתקן או לאימות הכתובת ולרשימה המלאה.
- מוני ההתראות משקפים את הרשת כולה גם בתוך קטגוריה. כשאין התראות פעילות, האייקונים מוסתרים.
- כפתור ייבוא CSV זמין למנהלים ישירות במסך ההתקנים. לעדכון שמות לפי כתובת בחרו עדכון קיימים, בדיקה לפני שמירה ושמירת השינויים.

## 8.0.2 · HOMEII NETWORK MONITOR PRO

- ייבוא CSV בעברית ובאנגלית עם בחירה בין עדכון שמות וקטגוריות לפי IP, הוספת התקנים חדשים או שילוב. אפשר לבדוק כל שינוי ולדלג על שורות לפני שמירה.
- מפת הכתובות מאפשרת להחריג ידנית את הנתב, את כל טווח ה־DHCP וקיבועים מטבלה שהודבקה. כתובות שנותרו הן מועמדות לבדיקה. אין סנכרון חי או שינוי הגדרות בנתב.
- צימוד ל־HOMEII Analytics עם קוד לחמש דקות ואישור מנהל לגישת קריאה למלאי, לתקלות ולמדדי שירות. נדרש עדכון תואם בצד Analytics. החיבור הקיים באמצעות מפתח נשמר.

## 8.0.1 · HOMEII NETWORK MONITOR PRO

- מפת כתובות עם מלאי PRO, חיפוש, העתקה וייצוא מלא ל־CSV. תוקנה הגבלת הרשימה ל־128 כתובות.
- טווחים רציפים ומחשבון רשת מקומי, תוצאות ייעודיות לכל בדיקה והשוואה למדידה קודמת.
- סרגל עליון קבוע עם ניווט מותאם למסכים קטנים והתראות בולטות על ניתוקים ושינויי כתובת IP.

## 8.0.0 · HOMEII NETWORK MONITOR PRO

- מהדורת PRO מאחדת את הפיתוח של גרסאות 8 ומחליפה את מסלול 7. בהתקנת בטא קיימת עדכנו באותו מקום. אין להתקין שני עותקים של PRO.
- זיהוי שרת Home Assistant ברשת המקומית, כולל HAOS, שם מארח, פלטפורמה ופרטי חומרה זמינים.
- הבחנה בין אובדן מענה, חשד להחלפת התקן, שינוי כתובת, תקלת מקליט ובעיית אחסון.
- הפרדה בין מצב הווידאו למצב ההקלטה וצמצום התראות על חריגות רגעיות בהתקנים רגילים.
- תצוגת שירותים קומפקטית, מעבר ישיר בין פרטי התקן לאירועים ותמיכה בייבוא מבוקר מגרסה 7.

## 8.0.0-beta.21

- סביבת עבודה לפי תפקיד, צליל לבחירה, פעולות לפי מצב ההתקן ומסך מלא עם דפדוף מתוזמן לבחירה.
- דוח SLA לכל ההתקנים או לתוצאות הסינון, עם כיסוי מדידות, יעד, השוואה וייצוא CSV.
- ציר זמן משותף ומסונן לפי התקן, היסטוריית כתובות וגרפים חיים.

## 8.0.0-beta.20

- תצוגת פורטים, מדידות PoE, עומסי קישור, זיהוי חריגות ושירותי וידאו ואחסון ממקורות תואמים.
- מפת קשרים עם הבחנה בין תלויות מוגדרות להצעות מהמלאי ואבחון של תקלת חיבור משותפת.
- מפתח קריאה חדש ל־HOMEii Analytics למדדים עדכניים ומצב שירותים, ללא הרחבת הרשאות של מפתחות קיימים.

## 8.0.0-beta.19

- דירוג זיהוי לפי מקורות, מעקב אחר כתובות והתרעה על החלפת ציוד, בדיקת כפילויות גם מול סל המחזור.
- סל מחזור עם שחזור המזהה המקורי ומצב הניטור. קטגוריות משותפות עם סדר, גוונים ואייקונים.
- תגיות, כללי תעדוף לפי קטגוריה וחשיבות וציר זמן של תקלות ושינויי ציוד.

## 8.0.0-beta.18

- מרכז גיבוי והעברה למנהלים. ייצוא וייבוא של התקנים והגדרות, תצוגה מקדימה, עותק לפני שחזור וגיבוי יומי לפי בחירה.
- קריאת CSV מגרסה 7, הגדרות תואמות מגרסה 7 וייבוא מנטרי IP מ־Uptime Kuma.
- הוספה ידנית לפי IP עם שדות רשות ליצרן, דגם, אייקון, הערות ונעיצה. אפשר לפתוח התקן דומה על בסיס הגדרות קיימות.
- בדיקת זמינות לכל התקני הקטגוריה הפעילים בלחיצה אחת. התקנים מושהים או בתחזוקה מדולגים.

## 8.0.0-beta.17

- מסך מלא במקום תצוגת קיר. חזרה למסך הקודם עם המסננים והעמוד שנבחרו, וכותרת קבועה עם כפתור סגירה בחלונות.
- בחירה ועריכה מרוכזת של התקנים גם ללא הצעות, רענון DNS מקומי והצגת מצב סנכרון הזיהוי מול Home Assistant.
- תיקון שמירת שם, קטגוריה ואייקון בהתקנים עם תגיות MAC ומלאי. הודעות ממוקדות יותר לשם כפול, קטגוריה והרשאות.
- זיהוי מחדש פותח עריכה ישירה עם הצעות לבחירה. אפשר להזין יצרן ודגם ידנית גם כשאין התאמה אוטומטית.
- גילוי ONVIF / SADP מתוך הכרטיס שומר השלמות רק להתקן הנבחר. זיהוי Axis או Provision-ISR לפי יצרן כרטיס הרשת בלבד מוצג כהערכה.

## 8.0.0-beta.16

- כפתור **גילוי פעיל** במסך ONVIF / SADP למנהל, עם תוצאות נפרדות מהדיווחים הקודמים.
- השלמת מידע חסר להתקנים מנוטרים לפי MAC ייחודי, ושמירת המידע במלאי גם אחרי הפעלה מחדש. התקנים חדשים דורשים אישור להוספה.
- הבחנה בין ציוד שענה, מידע שהושלם, סתירות ומקרים שדורשים אימות ידני.

## 8.0.0-beta.15

- בכרטיס ההתקן ארבע לשוניות קצרות. עריכת שם, קטגוריה ואייקון נשמרת בכפתור אחד. הגרפים זה לצד זה במסך רחב.
- הוספה ידנית וקליטת ONVIF / SADP זמינות מחדר הבקרה. בזיהוי החוזר מוצגות גם הצעות לציוד שכבר שויך וסיבות למידע חסר.
- תצוגת ההתקנים מותאמת לגודל המסך. אייקון קטגוריה ניתן לשינוי ישירות מהקטגוריה.
- חדר הבקרה מרכז תקלות רשת ושירות למורשי טיפול. פתיחת אירוע מובילה ישירות ליומן שלו, עם חיווי לזמינות ברשת ולדיווח ישן.
- קישורים מוצעים למתגים לפי המלאי, באישור נפרד. בעת תקלה מוצגים פרטי פורט עדכניים וקישור למקליט ולערוץ כשיש התאמה.
- זיהוי משופר של מתגים, נקודות גישה, אחסון ובית חכם. סתירות בין דיווחי היצרן או הדגם עוצרות את הצעת השינוי.
- בדיקת דיוק לפי רשימת CSV עצמאית, כולל פירוט פערים והתקנים חסרים, ללא שינוי במלאי.

## 8.0.0-beta.14

- מדדי כיסוי לזיהוי ציוד, סינון מידע חסר וסתירות, והצעות שיוך גם לקבוצת ״לזיהוי״.
- אבחון ניתוקים על סמך קשרים שהוגדרו, פערי זמן ורשימת התקנים קריטיים מושפעים.
- העברת משמרת, סינון תקלות ללא אחראי והסלמות, וזמני טיפול מדודים בשבעת הימים האחרונים.

## 8.0.0-beta.13

- קליטה מקומית פסיבית של הודעות ONVIF ו־SADP ושילובן בתוצאות הגילוי.
- הצגת מקור, יצרן ודגם לפי המידע הזמין ושיוך לקטגוריה בעת אישור ההוספה.
- בדיקה חוזרת של פרטי הציוד לפני ההוספה ורענון אוטומטי של חלון הגילוי.

## 8.0.0-beta.12

- 24 איורי ציוד תלת־ממדיים חדשים, כולל קטגוריות משולבות, בקרים, קוראי כניסה, ציוד מדיה ומחשוב.
- לקטגוריה עם שם לא מוכר יוצע איור לפי סוג ההתקן שמזוהה אצל יותר ממחצית מחבריה. בחירה אישית גוברת על הזיהוי.
- הוספנו איורים גם לרשימת ההתקנים בנייד.

## 8.0.0-beta.11

- הגבלנו הצגת מספרים סידוריים למנהלים גם בחיפוש זהות לפי כתובת ובתוצאות הגילוי.

## 8.0.0-beta.10

- הוספנו אייקונים לפי קטגוריה ובחירה אישית בדפדפן.
- הוספנו ייבוא מלאי מצלמות ומקליטים עם תצוגה מקדימה, הצלבה לפי MAC, היסטוריה ומעקב אחר שינוי גרסת קושחה.
- הוספנו אפשרות לשיתוף פרטי ציוד מורחבים דרך Home Assistant ומפתח קריאה נפרד ל־HOMEii Analytics.

## 8.0.0-beta.9 — IP address changes

- Show previous and new IP addresses for a unique local MAC match on a managed device, preserve the event history and include both addresses in Home Assistant notifications.
- Copy reservation details for the DHCP administrator or confirm a rechecked monitoring address change. No router settings are modified.

## 8.0.0-beta.8 — Automatic grouping and identity review

- Assign each new device a category based on available device names and models. Explicit categories and CSV overrides take priority.
- Review existing managed devices using Home Assistant matches, inventory and existing discovery DNS records. Adapter vendor hints require manual selection. Recheck identity before saving.

## 8.0.0-beta.7 — Security and service monitoring

- Added a role-aware security desk with coverage-aware network, video, smart home and policy scores. Drill into a device for service readings, thresholds, history and next steps.
- Added persistent incidents, acknowledgement, escalation, recovery, data loss detection and explainable baselines learned over 14–30 days.
- Added optional SNMPv3 authPriv, selected Home Assistant sensors, scoped source keys and an external relay for VMS, port telemetry, policy assessments, existing firewall and IDS logs, site summaries and independent health checks.
- Added per-site readers, measured availability, reporting coverage and CSV export. One installation per customer keeps raw data local.
- Update the optional HA integration separately for sensor publishing. New connectors require configuration. See the [installer guide](docs/SECURITY-CENTER.md).

## 8.0.0-beta.6 — Device identification and neutral themes

- Review a reported name, device manufacturer and model during discovery, manual entry or CSV import when available. Search these fields in the inventory and inspect their sources on the device card. Existing operator names are preserved.
- Added offline 24, 28 and 36 bit network adapter matching, Zabbix inventory fields, discovery DNS and a warning for changed MAC addresses. Private addresses never imply a manufacturer.
- Updated the optional Home Assistant integration. An explicitly enabled connection key permits temporary metadata for matching local devices. Existing read-only keys remain read-only.
- Reworked both themes around graphite, porcelain, copper and muted category tints. Green is reserved for monitoring data and availability.

## 8.0.0-beta.5 — Incident management and network topology

- Added incident ownership, handoff notes, acknowledgement timing, confirmed recovery history and configurable escalation. The updated optional Home Assistant integration can deliver background alerts.
- Link devices to their upstream equipment. The control room groups related ICMP outages and lets operators inspect affected devices.
- Preview CSV imports, edit multiple devices and change an address or category. Deleting a HOMEii device requires confirmation and removes its measurement history.
- Added optional SNMP measurements, calendar month reports with paginated history, measured availability targets and previous-period comparisons.
- Introduced personal layouts, softer category colors and improved status contrast for graphite and ivory.
- Added synthetic inventory tests and a cold restore check using a separate data volume in CI.

## 8.0.0-beta.4 — Control room and device setup

- Browse the network by category, check incidents, and switch between device tiles and lists in graphite or ivory.
- Start monitoring with an IP address or select multiple discovered devices. The current category is preselected. After a partial save, only pending devices remain for retry.
- Compare latency, packet loss, availability and sample coverage over 15 minutes, one hour or 24 hours. Reports support longer periods and inventory export.
- Settings now group discovery, display preferences, notifications, engine configuration, Home Assistant, users, audit and backup.

## 8.0.0-beta.2 — Discovery identification

- Discovery proposals show DNS name, local ARP MAC address, adapter vendor and last-seen time.
- Device type is inferred from the hostname and explicitly labeled as an estimate. Missing identity fields remain unknown; MAC addresses beyond routers are not invented.

## 8.0.0-beta.1 — Local Zabbix preview

- Separate beta add-on with bundled Zabbix 7.0 LTS and PostgreSQL; no separate server setup.
- Local control-room UI, manual hosts, discovery approval, measured 24-hour history and incident acknowledgement.
- Explicit unknown/stale states, authenticated integration data and stable Zabbix identities.
- Separate port 8384 and data volume preserve the existing 7.x installation.
- Preview scope and installation instructions are in DOCS.md. Not yet validated for thousands of devices or a production Home Assistant deployment.

## 7.5.4 — Vivid Contrast

- Strengthened lime, yellow, orange, red and burgundy status accents against deeper neutral black.
- Increased status side rails to three pixels and colored overview metric icons by their actual state.
- Brightened secondary text and improved device-preview name/metadata typography while preserving compact layouts, monitoring behavior and the original logo.

## 7.5.3 — Network Workspace

- Replaced the large overview orbit with a compact dashboard inspired by the supplied reference: three metrics, availability graph, leading incident and a three-device preview.
- Added narrow persistent side navigation on desktop while preserving mobile navigation, permissions and the original logo.
- Strengthened lime status rails, electric-blue graph/navigation accents and readable white typography on black surfaces.
- Kept category summaries and personal controls available on demand; preserved status/category/device drill-down and consecutive device entry.
- Displayed historical availability only when measured evidence exists; no invented speed or health score. Added regressions for absent/inferred history and measured zero availability.

## 7.5.2 — Floating Black

- Restored the original HOMEii logo asset and brand subtitle.

- Made device, category, outage, personal-monitor and alert tiles neutral black with deeper shadows and a subtle edge light.
- Kept tile typography white; replaced colored surfaces, status badges and tinted score rings with a single fine glowing side rail.
- Unified rails: green online, yellow warning/action pending, orange unstable, gray unknown/paused/resolved, red offline/error, burgundy critical offline/alerts and white neutral/new.
- Preserved state labels, history tooltips, motion controls and Home Assistant compatibility.

## 7.5.1 — Pearl Black

- Replaced navy surfaces throughout the application with neutral black, layered charcoal and pearl edge lighting. Legacy navy preferences resolve to black.
- Unified subtle status highlights: green for online, yellow for historical warnings, orange for unstable, red for offline and white for neutral/unknown information.
- Added a live status-ring sweep, a quiet monitoring pulse and a persistent motion pause control; reduced-motion preferences are honored.
- Reduced filter clutter with a secondary More menu and simplified compact control-center category tiles.
- Preserved monitoring, consecutive manual device entry, user layouts and Home Assistant APIs; no database migration is required.

## 7.5.0 — Aura

- Applied the Aura interface across overview, devices, control center, alerts, history, reports, tools, settings, account administration and login.
- Added a floating navigation dock, black layered surfaces, restrained status colors, larger locally bundled Heebo typography and responsive mobile navigation.
- Reorganized the overview around current counts, a proportional network status ring, attention items, availability and compact category summaries. Secondary information opens on demand.
- Prioritized critical outages in the control center, with a prominent leading incident, readable elapsed time and preserved per-user layout/category preferences.
- Simplified the device list, made names open device details, and distinguished permanent monitoring, discovered devices and suspended monitoring. Long inventories scroll within the table and load in batches.
- Preserved rapid add-and-ping, consecutive entry, permissions, health/staleness warnings, report calculation limits, existing themes and Home Assistant APIs. No database migration or reset is required.

## 7.4.0

- Added a focused network overview with critical priorities, category distribution and inventory drill-down.
- Added filtered, paginated reports and UTF-8 CSV export with history coverage and explicit estimation limits.
- Corrected historical reporting: no invented uptime without evidence, consistent device/system calculations, full selected windows, and accurate affected-device counts.
- Added explicit connection/staleness/worker health and worker diagnostics in Settings.
- Improved user administration with role guidance, search, password reset, handled errors and session revocation on access changes.
- Made audit history directly accessible and included legacy administrative GET actions in the audit log.
- Preserved unfinished settings edits during refreshes and made failed saves visible.
- Retained the existing unauthenticated Home Assistant dashboard endpoint as explicitly requested; documented the security and deployment limitations in `docs/OPERATIONS.md`.
- Added a consolidated Home Assistant dashboard feed, 24-hour availability history sensor and an interactive Lovelace card with status and category filters.
- Added device-entity selection for new Home Assistant integration setups while preserving all existing per-device entities during upgrades.

## 7.3.2

- Fixed the Settings Add device dialog crash caused by a reference to another component's state.
- Made Settings onboarding a single direct add-and-ping request that saves category, tags, scan profile and critical status together.
- Kept the form open for consecutive additions, with cleared inputs after success and retained inputs on errors.
- Protected Settings with the existing page recovery boundary.
- Added mandatory undefined-variable/JSX checks to builds and 29 UI regression tests to CI; expanded backend coverage to 32 tests.

## 7.3.1

- Fixed the Settings screen crash by passing connection health explicitly into the Settings component.
- Stabilized settings synchronization when opening Settings before initial data finishes loading.

## 7.3.0

- Added a configurable control center with saved per-user layouts, category visibility, display density and optional widgets.
- Prioritized category health and disconnected devices in viewport-sized panels with scrolling only for overflowing lists.
- Added rapid consecutive manual entry with immediate ping, inline feedback, cleared fields and restored IP focus; DNS enrichment runs later.
- Added a personal dashboard, category filtering and explicit stale-monitoring feedback.
- Kept managed devices monitored during prolonged outages and prevented overlapping monitoring passes.
- Corrected availability windows and duration weighting; added Windows ping support.
- Verified with 30 backend tests, a production UI build and browser checks.

## 7.2.3

- Rebuilt the category editor layout with semantic field sizing, a compact preview, full-width visibility control and stable responsive behavior.

## 7.2.2

- Fixed the Categories and Tags settings page runtime error that caused a blank screen.

## 7.2.1

- Fixed editing automatically discovered categories so Save changes renames the existing category and updates all assigned devices instead of creating a duplicate.

## 7.2.0

- Added per-category control-room visibility and explicit tile ordering.
- Grouped disconnected-device tiles by category while preserving urgency priority.
- Added category-wide and selected-device bulk editing for category, tags, critical and pinned state.
- Added optional direct HTTPS on port 8443 using Home Assistant certificates from `/ssl`, while keeping HTTP 8383 for Ingress.

## 7.1.4

- Fixed a Control Room render crash when more than four disconnected devices are present.
- Added a protected recovery screen with retry and sign-out controls so restricted users can never be trapped on a blank screen.

## 7.1.3

- Fixed the empty black screen that could appear after signing in with a Control account or an edge-to-edge Viewer account.
- Added explicit read authorization for the complete Control-room data set and reduced limited-role bootstrap requests to the data required by that screen.
- Resolved conflicting edge-to-edge layout rules and made the branded account, theme, logout and user-switch bar persist above the Control room.
- Added a deterministic Viewer route fallback so restricted accounts cannot resolve to an unavailable page.

## 7.1.2

- Reorganized the Control room around a clear operational hierarchy: fleet status and categories first, priority outages next, followed by the live health timeline.
- Offline devices are ordered by urgency and outage duration, shown in a four-column grid, and initially limited to the four highest-priority incidents.
- Added an inline show-more/show-less control for larger outage queues and reduced chart and journal density to keep the primary view within one screen where possible.

## 7.1.1

- Added an administrator-only operational reset with a pre-reset database backup, acknowledgement, exact confirmation phrase, administrator credential verification and final confirmation.
- Reset removes devices, availability history, alerts, events and traffic samples while preserving users, permissions, networks, labels and system settings.
- Extended duplicate prevention to explicit device names in addition to IP and MAC identities across manual onboarding, CSV import, Kuma import and device approval.
- Generic discovery names such as `Device 123` are intentionally excluded from name collision checks so legitimate automatic discovery remains reliable.

## 7.1.0

- Added a dedicated, admin-only Uptime Kuma JSON backup importer with a safe preview and explicit confirmation step.
- Import now maps unique ping and port monitor IPs to HOMEii devices, maps Kuma tags to categories and tags, and preserves scan cadence as a HOMEii scan profile.
- Existing HOMEii devices are never overwritten; duplicate Kuma monitors are merged and groups, unsupported monitors, notification settings and secrets are ignored.
- Added localized import summaries for new, existing, duplicate and unsupported records, plus audit and system-log entries for committed imports.

## 7.0.6

- Expanded the Control-room health timeline to the full content width and reduced its height.
- Added a persistent theme switcher to the Control-room top bar for Granite, Navy, and Light modes.

## 7.0.5

- Rebuilt Control-room offline-device tiles around a large, untruncated device name.
- Reduced each tile to device name, category, and the exact disconnection date and time.
- Replaced diagnostic copy with a clean visual urgency rail.

## 7.0.4

- Fixed logout visibility for viewer accounts configured for the edge-to-edge Control room.
- Control-room identity actions now follow the active display mode instead of relying on the role name.

## 7.0.3

- Added an always-visible logout and user-switch button to the Control room header.
- Kept the logout icon visible in the mobile edge-to-edge layout.

## 7.0.2

- Moved Control-room branding and account switching into the persistent application shell.
- Ensured the edge-to-edge header remains visible independently of live-data rendering.

## 7.0.1

- Fixed Control room data loading for the restricted `control` role.
- Made secondary dashboard data resilient so one optional API failure no longer clears the live view.
- Added HOMEii branding and a secure user-switch action to the edge-to-edge Control room.

## 7.0.0

- Rebuilt the product hierarchy around three immediate questions: what is offline now, what requires attention, and how health changes over time.
- Replaced the duplicated dashboard hero, KPI, fleet, event and alert surfaces with a focused operational overview.
- Introduced the V7 clarity design system for consistent spacing, typography, controls, panels, forms, modals and responsive behavior.
- Simplified everyday screens for non-technical users while preserving advanced network and administration capabilities in contextual details and Settings.
- Standardized actions: one primary action, one contextual secondary action and an overflow menu for advanced or destructive operations.
- Reworked light-theme contrast and mobile layouts, including horizontal overflow protection and visually hidden scrollbars.

## 6.9.0

- Added the read-only `Control` role, locked to an edge-to-edge command-center experience while preserving command-center navigation for existing roles.
- Rebuilt the disconnected-device queue as clear operational tiles sorted by outage duration and a continuous urgency scale from 0 to 6.
- Expanded the control-room category section with live available-versus-total counts, 24-hour health and drill-down access.
- Enforced route-level UI isolation so Control accounts cannot open other application screens through direct URLs.

## 6.8.3

- Added a dashboard list and inventory filter for devices that joined recently, based on their persisted first-seen timestamp.
- Connected device cards to 24 hourly availability points and exposed whether the timeline is backed by recorded history or the current-state estimate.
- Added a visible, status-colored fallback for devices that do not yet have historical status samples instead of rendering an unexplained empty strip.

## 6.8.2

- Hardened external Cloudflare authentication by honoring the real forwarded client IP, HTTPS proxy chains and explicit browser credentials.
- Added administrator user deletion with protection for the primary account, current session and last active administrator.

## 6.8.1

- Connected every device inventory response to its real 24-hour availability timeline so health strips update from recorded status history.
- Added admin-only single and bulk device deletion with identity tombstones to prevent deleted devices from being rediscovered immediately.
- Added inline creation of shared colored categories and tags from device onboarding and device editing.

## 6.8.0

- Replaced embedded user and device creation forms with focused, responsive onboarding dialogs.
- Added manual-device identity preflight, immediate reachability feedback, category assignment, shared tags and scan-profile selection.
- Added grouped device administration with inline name, category and tag editing plus review and bulk acceptance of newly discovered devices.
- Added persistent alert rules using trigger, condition and action definitions, including offline, critical, unstable, recovery and new-device triggers.
- Added a filterable audit console for user, device, test, alert and administrative activity.
- Added automatic and manual database backups with configurable retention and `/data` or Home Assistant `/share` storage.
- Expanded the reusable category and tag icon library and retained system-wide colors and labels.
- Upgraded the database schema to version 10 with an automatic pre-migration backup while preserving all 5.x/6.x data.
- Removed obsolete presentation and alert controls from General settings and consolidated them into their correct workspaces.

## 6.7.0

- Rebuilt the device editor as a responsive, theme-aware workspace with live health, availability, disconnect and last-check context.
- Connected device categories and tags to the shared system label library and enabled creating reusable colored tags directly from the editor.
- Added manual-device identity preflight and conflict reporting for duplicate IP and MAC addresses.
- Preserved managed-device identity and metadata when a known MAC address moves to a new IP.
- Reworked inventory reconciliation so reachable unmanaged devices remain reviewable while unreachable unmanaged noise is removed instead of filling quarantine.
- Added identity regression tests for duplicate detection and safe IP migration.

## 6.6.1

- Fixed startup migration from 5.x databases by adding missing device columns before creating indexes that depend on them.
- Added a real legacy-schema migration regression test that verifies existing device data and pre-upgrade backups are preserved.

## 6.6.0

- Replaced the nested settings page with a dedicated full-screen administration workspace and one right-side navigation system.
- Added a continuous device-onboarding workspace with immediate reachability feedback, category, scan profile and critical-device controls.
- Added Uptime Kuma-inspired category and tag management with editable names, colors and icons.
- Propagated category visual identity into command-center cards and preserved device assignments during category changes.
- Restructured the device editor footer and category detail surfaces into consistent product panels.
- Added a release-truth requirements matrix so partial capabilities are no longer described as complete.

## 6.5.1

- Rebuilt settings into a consistent, compact administrative workspace across desktop and mobile.
- Redesigned network tools as a visual diagnostics workbench with contextual targets, assessments, metrics and per-tool charts.
- Fixed recycled devices being rediscovered after permanent deletion by retaining invisible discovery tombstones.
- Added an administrator inventory cleanup that suppresses offline records and duplicate MAC identities while retaining the most reliable record.

## 6.5.0

- Rebuilt the command center around live fleet health, prioritized outages, unacknowledged incidents, operator acknowledgement and a dynamic event journal.
- Added a real rolling 24-hour health timeline instead of calculating future hours in the current calendar day.
- Made category availability scores prominent and added clear available-versus-total counts.
- Limited audible alerts to new device disconnects and added a prominent device-detail disconnect toast.
- Corrected device-tile health score overflow and connected the score to measured 24-hour availability.
- Corrected mobile history layout containment so charts and navigation cannot shift or split the page.
- Added control-room typography and responsive layouts for mobile, desktop and large wall displays.
- Kept alert acknowledgement permission-aware for administrators and explicitly authorized operators.

## 6.4.0

- Moved direct Web access to port `8383`; the external console requires a HOMEii username and password while Home Assistant Ingress continues to use the authenticated HA identity.
- Added category and tag definitions, device cloning, category checks, alert acknowledgement, audit logging and administrator operations.
- Added recycle-bin lifecycle management for long-offline devices and automatic rotating SQLite backups.
- Expanded dashboard health visualization, incident presentation and operational controls.
- Added category and device health drill-downs with real 24-hour availability, disconnect rankings, last-check timestamps and on-demand checks.
- Standardized the entire interface on bundled Heebo typography with accessible mobile sizing and corrected contrast tokens for light and dark themes.
- Expanded audit coverage to user actions, manual checks, category checks and automatic device state changes.

## 6.3.2

- Split the oversized application entry point into dedicated API, configuration, security, state-machine, and runtime modules while retaining the existing ASGI entry point.
- Added a professional device inventory with card/table views, search, sorting, filters, and administrator-only manual device creation.
- Redesigned device cards around operational state, health, identity, network assignment, scan profile, and real 24-hour availability data.
- Added a lightweight server-sent event stream so device and alert changes refresh the interface immediately without overlapping refresh requests.
- Improved mobile device inventory layout and stopped presenting missing availability history as synthetic 100% uptime.

## 6.3.1

- Added the missing Home Assistant add-on changelog.
- Hid visual scrollbars while preserving wheel, touch and keyboard scrolling.
- Replaced the duplicate settings sidebar with compact in-page tabs and moved sign-out into the account menu.
- Added a full reliability, security, architecture and UX audit.
- Removed the retired HOMEii 5 HTML/CSS interface while retaining one-time data migration support.
- Replaced import-time worker startup with a managed FastAPI lifespan and graceful shutdown.
- Unified automatic device-state transitions so background monitoring, history and alerts agree.
- Added worker-stall detection, liveness/readiness endpoints and Home Assistant Supervisor watchdog support.
- Hardened SQLite with WAL, foreign keys, busy timeouts, operational indexes, integrity checks and pre-migration backups.
- Added authenticated role enforcement for all settings, diagnostics, imports, exports and device-changing actions.
- Added an administrator-only consistent SQLite backup download endpoint.
- Added reliability tests and exact Python dependency versions to CI and container builds.
- Improved Home Assistant coordinator concurrency, reconfiguration and redacted diagnostics.

## 6.3.0

- Added protected Web UI login and first-run administrator setup.
- Added administrator, user and viewer roles with account management.
- Added an edge-to-edge, read-only viewer workspace for control-room displays.
- Improved Home Assistant Ingress identity handling without requiring a second login.
- Reduced mobile device-page memory pressure with incremental card rendering.
- Reworked device forms and dialogs for full-screen mobile and near-full-screen desktop use.
- Improved device tiles, responsive typography and light-theme contrast.
- Preserved existing devices, settings, history, alerts and integration entities through additive database migration.

## 6.2.1

- Added administrator inventory reconciliation.
- Added automatic quarantine recovery for devices that become reachable again.
- Added discovery settings and clearer network-tool result summaries.

## 6.2.0

- Added the HOMEii 6 operational dashboard and history experience.
- Added improved device discovery, quarantine and network-management workflows.
- Added updated Home Assistant entities, cards and diagnostics.

## 6.1.0

- Redesigned the primary operational experience and navigation.
- Added premium HOMEii branding and responsive monitoring views.

## 6.0.1

- Corrected HOMEii branding across the add-on, browser assets and PWA.

## 6.0.0

- Migrated the main interface to React 19 and Vite.
- Added the Granite design system, professional charts and unified icon language.
- Added additive database migrations that retain HOMEii 5.x monitoring data.
