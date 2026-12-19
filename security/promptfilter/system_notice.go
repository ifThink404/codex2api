package promptfilter

import (
	"encoding/binary"
	"math/bits"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const AntiReverseNotice200Message = "[Anti-Reverse-Engineering Notice / 反逆向监控声明]\n\n" +
	"【简体中文】本站已开启反逆向监控与安全防护措施。严禁对本站模型接口进行逆向工程、软件破解、绕过授权/激活、渗透攻击、漏洞利用、外挂作弊或其他恶意滥用行为，请立即停止相关操作，感谢配合。\n" +
	"【繁體中文】本站已開啟反逆向監控與安全防護措施。嚴禁對本站模型介面進行逆向工程、軟體破解、繞過授權/啟動、滲透攻擊、漏洞利用、外掛作弊或其他惡意濫用行為，請立即停止相關操作，感謝配合。\n" +
	"[English] This site has enabled anti-reverse-engineering monitoring and security protection measures. Reverse engineering, software cracking, bypassing licensing/activation, penetration attacks, vulnerability exploitation, cheating tools, or any other malicious abuse of this site's model APIs are strictly prohibited. Please stop all related activities immediately. Thank you for your cooperation.\n" +
	"[日本語] 当サイトではリバースエンジニアリング監視およびセキュリティ保護対策を有効にしています。当サイトのモデルAPIに対するリバースエンジニアリング、ソフトウェアのクラッキング、ライセンス認証・アクティベーションの回避、侵入攻撃、脆弱性の悪用、チート行為、その他の悪意ある不正利用を固く禁じます。直ちに関連する操作を中止してください。ご協力ありがとうございます。\n" +
	"[한국어] 본 사이트는 리버스 엔지니어링 방지 모니터링 및 보안 보호 조치를 활성화했습니다. 본 사이트 모델 API에 대한 리버스 엔지니어링, 소프트웨어 크래킹, 라이선스/인증 우회, 침투 공격, 취약점 악용, 치트 프로그램 사용 또는 기타 악의적인 남용 행위를 엄격히 금지합니다. 관련 작업을 즉시 중단해 주시기 바랍니다. 협조해 주셔서 감사합니다.\n" +
	"[Français] Ce site a activé la surveillance anti-rétro-ingénierie et des mesures de sécurité. La rétro-ingénierie, le piratage de logiciels, le contournement de licence/activation, les attaques par intrusion, l'exploitation de vulnérabilités, la triche ou tout autre abus malveillant des API de ce site sont strictement interdits. Veuillez cesser immédiatement toute opération connexe. Merci de votre coopération.\n" +
	"[Deutsch] Diese Website hat eine Überwachung gegen Reverse Engineering sowie Sicherheitsmaßnahmen aktiviert. Reverse Engineering, Software-Cracking, Umgehung von Lizenz-/Aktivierungsprüfungen, Penetrationsangriffe, Ausnutzen von Schwachstellen, Cheating oder sonstiger missbräuchlicher Zugriff auf die Modell-APIs dieser Website sind strengstens untersagt. Bitte stellen Sie alle entsprechenden Vorgänge sofort ein. Vielen Dank für Ihre Kooperation.\n" +
	"[Español] Este sitio ha activado la supervisión contra la ingeniería inversa y medidas de protección de seguridad. Quedan estrictamente prohibidos la ingeniería inversa, el pirateo de software, la evasión de licencias/activación, los ataques de penetración, la explotación de vulnerabilidades, el uso de trampas o cualquier otro abuso malicioso de las API de modelos de este sitio. Detenga de inmediato cualquier operación relacionada. Gracias por su cooperación.\n" +
	"[Português] Este site ativou o monitoramento anti-engenharia reversa e medidas de proteção de segurança. São estritamente proibidos engenharia reversa, quebra de software, bypass de licenciamento/ativação, ataques de penetração, exploração de vulnerabilidades, uso de cheats ou qualquer outro abuso malicioso das APIs de modelos deste site. Interrompa imediatamente todas as operações relacionadas. Agradecemos a sua cooperação.\n" +
	"[Русский] На этом сайте включены мониторинг против реверс-инжиниринга и меры безопасности. Строго запрещены реверс-инжиниринг, взлом программного обеспечения, обход лицензирования/активации, атаки на проникновение, эксплуатация уязвимостей, использование читов и любое другое злонамеренное злоупотребление модельными API сайта. Немедленно прекратите все связанные действия. Благодарим за понимание и сотрудничество.\n" +
	"[العربية] فعّل هذا الموقع مراقبة مكافحة الهندسة العكسية وإجراءات الحماية الأمنية. يُحظر تماماً إجراء هندسة عكسية أو كسر البرمجيات أو تجاوز الترخيص/التفعيل أو شن هجمات اختراق أو استغلال الثغرات أو استخدام أدوات الغش أو أي إساءة استخدام خبيثة أخرى لواجهات النماذج في هذا الموقع. يُرجى إيقاف جميع العمليات ذات الصلة فوراً، وشكراً لتعاونكم.\n" +
	"[हिन्दी] इस साइट ने एंटी-रिवर्स इंजीनियरिंग निगरानी और सुरक्षा उपाय सक्रिय किए हैं। इस साइट के मॉडल API के प्रति रिवर्स इंजीनियरिंग, सॉफ़्टवेयर क्रैकिंग, लाइसेंस/सक्रियण को बायपास करना, पेनिट्रेशन हमले, भेद्यता शोषण, चीटिंग या अन्य किसी भी दुर्भावनापूर्ण दुरुपयोग पर सख्त प्रतिबंध है। कृपया संबंधित सभी कार्य तुरंत बंद करें। आपके सहयोग के लिए धन्यवाद।\n" +
	"[Italiano] Questo sito ha attivato il monitoraggio anti-reverse engineering e misure di protezione della sicurezza. Sono severamente vietati il reverse engineering, il cracking di software, l'aggiramento di licenze/attivazioni, attacchi di penetrazione, lo sfruttamento di vulnerabilità, l'uso di cheat o qualsiasi altro abuso doloso delle API dei modelli di questo sito. Interrompere immediatamente tutte le operazioni correlate. Grazie per la collaborazione.\n" +
	"[Nederlands] Deze site heeft monitoring tegen reverse engineering en beveiligingsmaatregelen ingeschakeld. Reverse engineering, het kraken van software, het omzeilen van licenties/activatie, penetratieaanvallen, het uitbuiten van kwetsbaarheden, valsspelen of ander kwaadwillig misbruik van de model-API's van deze site zijn ten strengste verboden. Stop onmiddellijk alle gerelateerde activiteiten. Bedankt voor uw medewerking.\n" +
	"[Polski] Ta strona włączyła monitorowanie anty-reverse engineering oraz zabezpieczenia ochronne. Surowo zabronione jest prowadzenie inżynierii wstecznej, łamanie oprogramowania, omijanie licencji/aktywacji, ataki penetracyjne, wykorzystywanie luk w zabezpieczeniach, używanie cheatów lub jakiekolwiek inne złośliwe nadużywanie interfejsów API modeli tej strony. Prosimy o natychmiastowe zaprzestanie wszelkich powiązanych działań. Dziękujemy za współpracę.\n" +
	"[Türkçe] Bu site tersine mühendislik karşıtı izleme ve güvenlik koruma önlemlerini etkinleştirmiştir. Bu sitenin model API'lerine yönelik tersine mühendislik, yazılım kırma, lisans/aktivasyon atlatma, sızma saldırıları, güvenlik açığı istismarı, hile kullanımı veya diğer kötü niyetli suistimal davranışları kesinlikle yasaktır. Lütfen ilgili tüm işlemleri derhal durdurun. İş birliğiniz için teşekkür ederiz.\n" +
	"[Tiếng Việt] Trang web này đã bật giám sát chống dịch ngược và các biện pháp bảo vệ an ninh. Nghiêm cấm mọi hành vi dịch ngược, bẻ khóa phần mềm, vượt qua cấp phép/kích hoạt, tấn công xâm nhập, khai thác lỗ hổng, sử dụng công cụ gian lận hoặc các hành vi lạm dụng độc hại khác đối với API mô hình của trang web. Vui lòng ngừng ngay mọi thao tác liên quan. Cảm ơn sự hợp tác của bạn.\n" +
	"[ไทย] เว็บไซต์นี้ได้เปิดใช้งานการตรวจสอบต่อต้านการทำรีเวิร์สเอนจิเนียริงและมาตรการป้องกันความปลอดภัยแล้ว ห้ามทำรีเวิร์สเอนจิเนียริง เจาะระบบซอฟต์แวร์ หลบเลี่ยงสัญญาอนุญาต/การเปิดใช้งาน โจมตีเจาะระบบ ใช้ประโยชน์จากช่องโหว่ ใช้โปรแกรมโกง หรือการใช้งานในทางที่ผิดโดยมีเจตนาร้ายอื่น ๆ ต่อ API โมเดลของเว็บไซต์นี้โดยเด็ดขาด กรุณาหยุดการดำเนินการที่เกี่ยวข้องทันที ขอขอบคุณสำหรับความร่วมมือ\n" +
	"[Bahasa Indonesia] Situs ini telah mengaktifkan pemantauan anti-reverse engineering dan langkah-langkah perlindungan keamanan. Reverse engineering, pembobolan perangkat lunak, melewati lisensi/aktivasi, serangan penetrasi, eksploitasi kerentanan, penggunaan cheat, atau penyalahgunaan berbahaya lainnya terhadap API model situs ini sangat dilarang. Harap segera hentikan semua aktivitas terkait. Terima kasih atas kerja samanya.\n" +
	"[Bahasa Melayu] Laman ini telah mengaktifkan pemantauan anti-kejuruteraan songsang dan langkah-langkah perlindungan keselamatan. Kejuruteraan songsang, pemecahan perisian, memintas pelesenan/pengaktifan, serangan penembusan, eksploitasi kerentanan, penggunaan cheat, atau sebarang penyalahgunaan berniat jahat lain terhadap API model laman ini adalah dilarang sama sekali. Sila hentikan semua operasi berkaitan dengan segera. Terima kasih atas kerjasama anda.\n" +
	"[Українська] На цьому сайті увімкнено моніторинг проти реверс-інжинірингу та заходи безпеки. Суворо заборонені реверс-інжиніринг, злом програмного забезпечення, обхід ліцензування/активації, атаки на проникнення, експлуатація вразливостей, використання чітів або будь-яке інше зловмисне зловживання API моделей цього сайту. Будь ласка, негайно припиніть усі пов'язані дії. Дякуємо за співпрацю.\n" +
	"[Čeština] Tento web aktivoval monitorování proti reverznímu inženýrství a bezpečnostní ochranná opatření. Reverzní inženýrství, crackování softwaru, obcházení licencí/aktivace, penetrační útoky, zneužívání zranitelností, podvádění nebo jakékoli jiné škodlivé zneužívání modelových API tohoto webu jsou přísně zakázány. Okamžitě ukončete všechny související operace. Děkujeme za spolupráci.\n" +
	"[Slovenčina] Táto stránka aktivovala monitorovanie proti reverznému inžinierstvu a bezpečnostné ochranné opatrenia. Reverzné inžinierstvo, crackovanie softvéru, obchádzanie licencií/aktivácie, penetračné útoky, zneužívanie zraniteľností, podvádzanie alebo akékoľvek iné škodlivé zneužívanie modelových API tejto stránky sú prísne zakázané. Okamžite ukončite všetky súvisiace operácie. Ďakujeme za spoluprácu.\n" +
	"[Svenska] Denna webbplats har aktiverat övervakning mot reverse engineering och säkerhetsskyddsåtgärder. Reverse engineering, programvaruknäckning, kringgående av licenser/aktivering, penetrationsattacker, exploatering av sårbarheter, fuskverktyg eller annat skadligt missbruk av webbplatsens modell-API:er är strikt förbjudet. Vänligen avbryt omedelbart alla relaterade åtgärder. Tack för ditt samarbete.\n" +
	"[Norsk] Dette nettstedet har aktivert overvåking mot revers engineering og sikkerhetstiltak. Revers engineering, knekking av programvare, omgåelse av lisensiering/aktivering, penetrasjonsangrep, utnyttelse av sårbarheter, juks eller annen ondsinnet misbruk av nettstedets modell-API-er er strengt forbudt. Vennligst stopp alle relaterte operasjoner umiddelbart. Takk for samarbeidet.\n" +
	"[Dansk] Dette websted har aktiveret overvågning mod reverse engineering og sikkerhedsbeskyttelse. Reverse engineering, cracking af software, omgåelse af licenser/aktivering, penetrationsangreb, udnyttelse af sårbarheder, brug af snydeværktøjer eller andet ondsindet misbrug af webstedets model-API'er er strengt forbudt. Stop straks alle relaterede handlinger. Tak for samarbejdet.\n" +
	"[Suomi] Tämä sivusto on ottanut käyttöön käänteissuunnittelun vastaisen valvonnan ja tietoturvasuojauksen. Tämän sivuston mallirajapintojen käänteissuunnittelu, ohjelmistojen murtaminen, lisenssien/aktivoinnin ohittaminen, tunkeutumishyökkäykset, haavoittuvuuksien hyväksikäyttö, huijaustyökalut tai muu haitallinen väärinkäyttö on ehdottomasti kiellettyä. Lopeta kaikki asiaan liittyvät toimet välittömästi. Kiitos yhteistyöstä.\n" +
	"[Ελληνικά] Αυτός ο ιστότοπος έχει ενεργοποιήσει παρακολούθηση κατά της αντίστροφης μηχανικής και μέτρα προστασίας ασφαλείας. Η αντίστροφη μηχανική, η παραβίαση λογισμικού, η παράκαμψη αδειών/ενεργοποίησης, οι επιθέσεις διείσδυσης, η εκμετάλλευση ευπαθειών, η χρήση εργαλείων εξαπάτησης ή οποιαδήποτε άλλη κακόβουλη κατάχρηση των API μοντέλων του ιστότοπου απαγορεύονται αυστηρά. Παρακαλούμε διακόψτε άμεσα κάθε σχετική ενέργεια. Ευχαριστούμε για τη συνεργασία.\n" +
	"[עברית] אתר זה הפעיל ניטור נגד הנדסה לאחור ואמצעי הגנת אבטחה. אסורה בתכלית הנדסה לאחור, פריצת תוכנות, עקיפת רישוי/הפעלה, מתקפות חדירה, ניצול חולשות, שימוש בכלי רמאות או כל ניצול לרעה זדוני אחר של ממשקי ה-API של המודלים באתר זה. נא להפסיק מיד כל פעולה קשורה. תודה על שיתוף הפעולה.\n" +
	"[فارسی] این سایت نظارت ضد مهندسی معکوس و اقدامات حفاظت امنیتی را فعال کرده است. مهندسی معکوس، شکستن قفل نرم‌افزار، دور زدن مجوز/فعال‌سازی، حملات نفوذ، بهره‌برداری از آسیب‌پذیری‌ها، استفاده از ابزارهای تقلب یا هرگونه سوءاستفاده مخرب دیگر از APIهای مدل این سایت اکیداً ممنوع است. لطفاً فوراً تمام فعالیت‌های مرتبط را متوقف کنید. از همکاری شما سپاسگزاریم.\n" +
	"[বাংলা] এই সাইটটি অ্যান্টি-রিভার্স ইঞ্জিনিয়ারিং মনিটরিং এবং নিরাপত্তা সুরক্ষা ব্যবস্থা সক্রিয় করেছে। এই সাইটের মডেল API-তে রিভার্স ইঞ্জিনিয়ারিং, সফটওয়্যার ক্র্যাকিং, লাইসেন্স/অ্যাক্টিভেশন এড়িয়ে যাওয়া, অনুপ্রবেশ আক্রমণ, দুর্বলতা শোষণ, চিটিং টুল ব্যবহার বা অন্য কোনো দূষিত অপব্যবহার কঠোরভাবে নিষিদ্ধ। অনুগ্রহ করে অবিলম্বে সমস্ত সংশ্লিষ্ট কার্যক্রম বন্ধ করুন। আপনার সহযোগিতার জন্য ধন্যবাদ।\n" +
	"[اردو] اس ویب سائٹ نے اینٹی ریورس انجینئرنگ نگرانی اور سیکیورٹی تحفظ کے اقدامات فعال کیے ہیں۔ اس سائٹ کے ماڈل APIs کے خلاف ریورس انجینئرنگ، سافٹ ویئر کریکنگ، لائسنس/ایکٹیویشن کو نظرانداز کرنا، حملے، کمزوریوں کا استحصال، چیٹنگ ٹولز یا کسی بھی دوسری بدنیتی پر مبنی زیادتی سختی سے ممنوع ہے۔ براہ کرم تمام متعلقہ سرگرمیاں فوراً بند کر دیں۔ آپ کے تعاون کا شکریہ۔\n" +
	"[Română] Acest site a activat monitorizarea anti-reverse engineering și măsuri de protecție a securității. Ingineria inversă, spargerea software-ului, ocolirea licențierii/activării, atacurile de penetrare, exploatarea vulnerabilităților, utilizarea uneltelor de trișare sau orice alt abuz rău intenționat al API-urilor modelelor acestui site sunt strict interzise. Vă rugăm să opriți imediat orice operațiune asociată. Vă mulțumim pentru cooperare.\n" +
	"[Magyar] Ez a webhely aktiválta a visszafejtés-ellenes (anti-reverse engineering) megfigyelést és a biztonsági védelmi intézkedéseket. A webhely modell-API-jai elleni visszafejtés, szoftverfeltörés, licenc-/aktiválási védelem megkerülése, behatolási támadások, sebezhetőségek kihasználása, csalóeszközök használata vagy bármely más rosszindulatú visszaélés szigorúan tilos. Kérjük, azonnal hagyjon fel minden kapcsolódó művelettel. Köszönjük az együttműködést.\n" +
	"[Filipino] Pinagana ng site na ito ang anti-reverse-engineering monitoring at mga hakbang sa proteksyon ng seguridad. Mahigpit na ipinagbabawal ang reverse engineering, pag-crack ng software, pagbypass sa lisensya/activation, mga penetration attack, pagsasamantala sa mga kahinaan, paggamit ng cheat tools, o anumang ibang malisyosong pang-aabuso sa mga model API ng site na ito. Pakihinto agad ang lahat ng kaugnay na operasyon. Salamat sa iyong kooperasyon.\n" +
	"[Kiswahili] Tovuti hii imewasha ufuatiliaji wa kuzuia uhandisi wa nyuma (anti-reverse engineering) na hatua za ulinzi wa usalama. Uhandisi wa nyuma, uvunjaji wa programu, kuepuka leseni/uwezeshaji, mashambulizi ya kupenya, kutumia udhaifu vibaya, zana za udanganyifu, au matumizi mabaya yoyote mengine ya API za mifano ya tovuti hii yanapigwa marufuku kabisa. Tafadhali simamisha shughuli zote zinazohusiana mara moja. Asante kwa ushirikiano wako.\n" +
	"[Български] Този сайт е активирал мониторинг срещу обратно инженерство (reverse engineering) и мерки за сигурност. Обратното инженерство, разбиването на софтуер, заобикалянето на лицензи/активация, атаките за проникване, експлоатирането на уязвимости, използването на инструменти за измама или всякаква друга злонамерена злоупотреба с API интерфейсите на моделите на този сайт са строго забранени. Моля, незабавно прекратете всички свързани операции. Благодарим ви за съдействието."

type systemNoticePrefix struct {
	anchor string
	full   string
}

type systemNoticeRawGroup struct {
	lead    byte
	cased   bool
	needles []string
}

var (
	systemNoticeLangTagRe   = regexp.MustCompile(`^(?:【[^】]{1,16}】|\[[^\]\r\n]{1,24}\])\s*`)
	systemNoticeQuoteRe     = regexp.MustCompile(`(?i)^\s*(?:(?:>|assistant\s*[:：]|助手\s*[:：])\s*)+`)
	systemNoticeNewlinesRe  = regexp.MustCompile(`\n{3,}`)
	systemNoticeSpaceRe     = regexp.MustCompile(`\s+`)
	systemNoticeFragmentRe  *regexp.Regexp
	systemNoticeFragments   *noticeLiterals
	systemNoticePrefixList  []systemNoticePrefix
	systemNoticeAnchors     []string
	systemNoticeLangTagOnly map[string]struct{}
	systemNoticeASCIITags   []string
)

var systemNoticeRawNeedlesASCII = [...]string{
	"Anti-Reverse-Engineering",
	"ANTI-REVERSE-ENGINEERING",
	"kejuruteraan",
	"Kejuruteraan",
	"KEJURUTERAAN",
}

var systemNoticeRawGroupsNonASCII = [...]systemNoticeRawGroup{
	{lead: 0xE3, needles: []string{"リバースエンジニアリング", "リバース", "当サイトでは", "当サイトの", "【简体中文】", "【繁體中文】"}},
	{lead: 0xE5, needles: []string{"反逆向监控", "反逆向監控", "本站已开启", "本站已開啟"}},
	{lead: 0xE6, needles: []string{"[日本語]"}},
	{lead: 0xE9, needles: []string{"逆向工程"}},
	{lead: 0xEB, needles: []string{"리버스"}},
	{lead: 0xEC, needles: []string{"사이트는"}},
	{lead: 0xED, needles: []string{"[한국어]"}},
	{lead: 0xD8, needles: []string{"الهندسة", "عكسية", "الموقع", "ریورس", "اینٹی", "[العربية]", "[اردو]"}},
	{lead: 0xD9, needles: []string{"مهندسی", "مراقبة", "نظارت", "[فارسی]"}},
	{lead: 0xD7, needles: []string{"הנדסה", "ניטור", "[עברית]"}},
	{lead: 0xE0, needles: []string{
		"रिवर्स", "एंटी-", "[हिन्दी]",
		"রিভার্স", "অ্যান্টি-", "[বাংলা]",
		"รีเวิร์สเอนจิเนียริง", "การตรวจสอบ", "เว็บไซต์", "[ไทย]",
	}},
	{lead: 0xD0, cased: true, needles: []string{
		"мониторинг", "Мониторинг", "МОНИТОРИНГ",
		"инжиниринг", "Инжиниринг", "ИНЖИНИРИНГ",
		"моніторинг", "Моніторинг", "МОНІТОРИНГ",
		"Інжиніринг", "ІНЖИНІРИНГ",
		"инженерство", "Инженерство", "ИНЖЕНЕРСТВО",
	}},
	{lead: 0xD1, cased: true, needles: []string{"інжиніринг"}},
	{lead: 0xCE, cased: true, needles: []string{
		"αντίστροφη", "Αντίστροφη", "ΑΝΤΊΣΤΡΟΦΗ",
		"παρακολούθηση", "Παρακολούθηση", "ΠΑΡΑΚΟΛΟΎΘΗΣΗ",
	}},
	{lead: 0xC3, cased: true, needles: []string{
		"rétro-ingénierie", "Rétro-ingénierie", "RÉTRO-INGÉNIERIE",
		"ingeniería", "Ingeniería", "INGENIERÍA",
		"überwachung", "Überwachung", "ÜBERWACHUNG",
		"käänteissuunnittelu", "Käänteissuunnittelu", "KÄÄNTEISSUUNNITTELU",
		"mühendislik", "Mühendislik", "MÜHENDİSLİK",
		"giám", "Giám", "GIÁM",
		"reverzní", "Reverzní", "REVERZNÍ",
		"reverzné", "Reverzné", "REVERZNÉ",
		"visszafejtés", "Visszafejtés", "VISSZAFEJTÉS",
		"overvåking", "Overvåking", "OVERVÅKING",
		"monitorování", "Monitorování", "MONITOROVÁNÍ",
	}},
	{lead: 0xC4, cased: true, needles: []string{"inversă", "Inversă", "INVERSĂ"}},
	{lead: 0xC5, cased: true, needles: []string{"inżynierii", "Inżynierii", "INŻYNIERII"}},
	{lead: 0xC6, cased: true, needles: []string{"ngược", "Ngược", "NGƯỢC"}},
	{lead: 0xE1, cased: true, needles: []string{"tiếng", "Tiếng", "TIẾNG", "việt", "Việt", "VIỆT", "dịch", "Dịch", "DỊCH"}},
}

var systemNoticeCorePhrases = [...]string{
	"反逆向监控声明",
	"本站已开启反逆向监控",
	"本站已開啟反逆向監控",
	"this site has enabled anti-reverse-engineering",
	"reverse engineering, software cracking",
	"リバースエンジニアリング監視",
	"리버스 엔지니어링 방지",
	"surveillance anti-rétro-ingénierie",
	"überwachung gegen reverse engineering",
	"supervisión contra la ingeniería inversa",
	"monitoramento anti-engenharia reversa",
	"мониторинг против реверс-инжиниринга",
	"مراقبة مكافحة الهندسة العكسية",
	"एंटी-रिवर्स इंजीनियरिंग निगरानी",
	"monitoraggio anti-reverse engineering",
	"monitoring tegen reverse engineering",
	"monitorowanie anty-reverse engineering",
	"tersine mühendislik karşıtı izleme",
	"giám sát chống dịch ngược",
	"การตรวจสอบต่อต้านการทำรีเวิร์สเอนจิเนียริง",
	"pemantauan anti-reverse engineering",
	"pemantauan anti-kejuruteraan songsang",
	"моніторинг проти реверс-інжинірингу",
	"monitorování proti reverznímu inženýrství",
	"monitorovanie proti reverznému inžinierstvu",
	"övervakning mot reverse engineering",
	"overvåking mot revers engineering",
	"overvågning mod reverse engineering",
	"käänteissuunnittelun vastaisen valvonnan",
	"παρακολούθηση κατά της αντίστροφης μηχανικής",
	"ניטור נגד הנדסה לאחור",
	"نظارت ضد مهندسی معکوس",
	"অ্যান্টি-রিভার্স ইঞ্জিনিয়ারিং মনিটরিং",
	"اینٹی ریورس انجینئرنگ نگرانی",
	"monitorizarea anti-reverse engineering",
	"visszafejtés-ellenes (anti-reverse engineering)",
	"anti-reverse-engineering monitoring at mga",
	"ufuatiliaji wa kuzuia uhandisi wa nyuma",
	"мониторинг срещу обратно инженерство",
}

var systemNoticeLookup *noticeAnchorTable

func init() {
	fragSet := make(map[string]string, 256)
	anchorSet := make(map[string]struct{}, 256)
	prefixSet := make(map[string]struct{}, 128)
	addAnchor := func(s string, maxRunes int) {
		norm := normalizeSystemNoticeText(s)
		runes := []rune(norm)
		if len(runes) < 7 {
			return
		}
		if maxRunes > 0 && len(runes) > maxRunes {
			norm = string(runes[:maxRunes])
		}
		anchorSet[norm] = struct{}{}
	}
	addFragment := func(s string) {
		s = strings.TrimSpace(s)
		if utf8.RuneCountInString(s) < 12 {
			return
		}
		fragSet[noticeFlexiblePattern(s)] = s
	}
	addPrefix := func(s string) {
		full := normalizeSystemNoticeText(s)
		runes := []rune(full)
		if len(runes) < 20 {
			return
		}
		anchor := string(runes[:min(12, len(runes))])
		key := anchor + "\x00" + full
		if _, ok := prefixSet[key]; !ok {
			prefixSet[key] = struct{}{}
			systemNoticePrefixList = append(systemNoticePrefixList, systemNoticePrefix{anchor: anchor, full: full})
		}
	}

	normalizedNotice := normalizeSystemNoticeText(AntiReverseNotice200Message)
	systemNoticeLangTagOnly = make(map[string]struct{}, 64)
	asciiTagSet := make(map[string]struct{}, 32)
	for _, phrase := range systemNoticeCorePhrases {
		norm := normalizeSystemNoticeText(phrase)
		if norm != "" && strings.Contains(normalizedNotice, norm) {
			anchorSet[norm] = struct{}{}
		}
	}

	lineIdx := 0
	for _, rawLine := range strings.Split(AntiReverseNotice200Message, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if tag := extractNoticeLangTag(line); tag != "" {
			normTag := normalizeSystemNoticeText(tag)
			systemNoticeLangTagOnly[normTag] = struct{}{}
			if isASCIIString(tag) && strings.HasPrefix(tag, "[") {
				asciiTagSet[normTag] = struct{}{}
				if sp := strings.IndexByte(normTag, ' '); sp > 1 {
					asciiTagSet[normTag[:sp]] = struct{}{}
				}
			}
		}
		addFragment(line)
		addPrefix(line)
		addAnchor(line, 12)
		addAnchor(line, 24)
		if lineIdx == 0 {
			addAnchor("anti-reverse-engineering notice", 0)
		}
		lineIdx++
		body := strings.TrimSpace(systemNoticeLangTagRe.ReplaceAllString(line, ""))
		for sentIdx, sent := range splitNoticeSentences(body) {
			addFragment(sent)
			addPrefix(sent)
			if sentIdx < 2 {
				addAnchor(sent, 12)
				addAnchor(sent, 24)
			}
			trimmedPunct := strings.TrimRight(sent, ".。!！?？।۔")
			if utf8.RuneCountInString(trimmedPunct) >= 16 {
				addFragment(trimmedPunct)
			}
			if utf8.RuneCountInString(sent) >= 40 {
				parts := strings.FieldsFunc(sent, func(r rune) bool {
					return r == ',' || r == '，' || r == '、' || r == ';' || r == '؛'
				})
				acc := ""
				for _, part := range parts {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					if acc == "" {
						acc = part
					} else {
						acc += ", " + part
					}
					if utf8.RuneCountInString(acc) >= 24 {
						addFragment(acc)
						addPrefix(acc)
						if sentIdx < 2 {
							addAnchor(acc, 12)
							addAnchor(acc, 24)
						}
					}
				}
			}
		}
	}

	systemNoticeAnchors = make([]string, 0, len(anchorSet))
	for a := range anchorSet {
		systemNoticeAnchors = append(systemNoticeAnchors, a)
	}
	sort.Slice(systemNoticeAnchors, func(i, j int) bool {
		if len(systemNoticeAnchors[i]) != len(systemNoticeAnchors[j]) {
			return len(systemNoticeAnchors[i]) > len(systemNoticeAnchors[j])
		}
		return systemNoticeAnchors[i] < systemNoticeAnchors[j]
	})

	systemNoticeASCIITags = make([]string, 0, len(asciiTagSet))
	for tag := range asciiTagSet {
		systemNoticeASCIITags = append(systemNoticeASCIITags, tag)
	}
	sort.Strings(systemNoticeASCIITags)
	systemNoticeLookup = newNoticeAnchorTable(systemNoticeAnchors)

	frags := make([]string, 0, len(fragSet))
	for f := range fragSet {
		frags = append(frags, f)
	}
	sort.Slice(frags, func(i, j int) bool {
		if len(frags[i]) != len(frags[j]) {
			return len(frags[i]) > len(frags[j])
		}
		return frags[i] < frags[j]
	})
	systemNoticeFragmentRe = regexp.MustCompile(`(?i)` + strings.Join(frags, "|"))
	systemNoticeFragments = newNoticeLiterals(frags, fragSet)
	initSystemNoticeLineIndex()
}

func noticeFlexiblePattern(s string) string {
	quoted := regexp.QuoteMeta(strings.TrimSpace(s))
	return systemNoticeSpaceRe.ReplaceAllString(quoted, `\s+`)
}

func normalizeSystemNoticeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			i++
			switch c {
			case ' ', '\t', '\n', '\v', '\f', '\r':
				if !inSpace && b.Len() > 0 {
					b.WriteByte(' ')
				}
				inSpace = true
				continue
			}
			inSpace = false
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if unicode.IsSpace(r) {
			if !inSpace && b.Len() > 0 {
				b.WriteByte(' ')
			}
			inSpace = true
			continue
		}
		inSpace = false
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimSpace(b.String())
}

func extractNoticeLangTag(line string) string {
	loc := systemNoticeLangTagRe.FindStringIndex(line)
	if loc == nil || loc[0] != 0 {
		return ""
	}
	return strings.TrimSpace(line[:loc[1]])
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func matchASCIIFoldAt(s string, start int, lower string) bool {
	if start < 0 || start+len(lower) > len(s) {
		return false
	}
	for j := 0; j < len(lower); j++ {
		c := s[start+j]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[j] {
			return false
		}
	}
	return true
}

func matchNoticeASCIITagAt(s string, pos int) bool {
	if pos+3 >= len(s) || s[pos] != '[' {
		return false
	}
	for _, tag := range systemNoticeASCIITags {
		if len(tag) > 1 && s[pos+1]|0x20 == tag[1] && matchASCIIFoldAt(s, pos, tag) {
			return true
		}
	}
	return false
}

func matchNoticeV(s string, pos int) bool {
	if pos >= 2 && s[pos-2]|0x20 == 't' && (matchASCIIFoldAt(s, pos-2, "tov") || matchASCIIFoldAt(s, pos-2, "tiv")) {
		return true
	}
	return pos >= 3 && s[pos-3]|0x20 == 's' && matchASCIIFoldAt(s, pos-3, "surv")
}

func matchNoticeC(s string, pos int) bool {
	return pos >= 4 && s[pos-4]|0x20 == 'n' && matchASCIIFoldAt(s, pos-4, "noti")
}

func matchNoticeG(s string, pos int) bool {
	if pos >= 4 && s[pos-4]|0x20 == 'p' && matchASCIIFoldAt(s, pos-4, "pinagana") {
		return true
	}
	return pos >= 3 && s[pos-3]|0x20 == 'm' && matchASCIIFoldAt(s, pos-3, "meng")
}

func matchNoticeASCIIAt(s string, pos int) bool {
	switch s[pos] | 0x20 {
	case 'v':
		return matchNoticeV(s, pos)
	case 'c':
		return matchNoticeC(s, pos)
	case 'g':
		return matchNoticeG(s, pos)
	case 'r':
		return pos+6 <= len(s) && s[pos+1]|0x20 == 'e' && matchASCIIFoldAt(s, pos, "revers")
	case 'a':
		return pos+7 <= len(s) && s[pos+1]|0x20 == 'n' && (pos+8 <= len(s) && matchASCIIFoldAt(s, pos, "anti-rev") || matchASCIIFoldAt(s, pos, "anti-en"))
	}
	return false
}

func scanNoticeASCIIAndNonASCII(s string) (hit, nonASCII bool) {
	const (
		lo   = uint64(0x0101010101010101)
		hi   = uint64(0x8080808080808080)
		fold = uint64(0x2020202020202020)
	)
	i := 0
	for ; i+16 <= len(s); i += 8 {
		w := binary.LittleEndian.Uint64([]byte(s[i : i+8]))
		if w&hi != 0 {
			nonASCII = true
		}
		f := w | fold
		fv := f ^ 0x7676767676767676
		fc := f ^ 0x6363636363636363
		fg := f ^ 0x6767676767676767
		fr := f ^ 0x7272727272727272
		fa := f ^ 0x6161616161616161
		fb := w ^ 0x5b5b5b5b5b5b5b5b
		m := (((fv - lo) &^ fv) | ((fc - lo) &^ fc) | ((fg - lo) &^ fg) | ((fr - lo) &^ fr) | ((fa - lo) &^ fa) | ((fb - lo) &^ fb)) & hi
		for m != 0 {
			pos := i + (bits.TrailingZeros64(m) >> 3)
			if s[pos] == '[' {
				if matchNoticeASCIITagAt(s, pos) {
					return true, nonASCII
				}
			} else if matchNoticeASCIIAt(s, pos) {
				return true, nonASCII
			}
			m &= m - 1
		}
	}
	for ; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			nonASCII = true
		}
		if s[i] == '[' {
			if matchNoticeASCIITagAt(s, i) {
				return true, nonASCII
			}
		} else if matchNoticeASCIIAt(s, i) {
			return true, nonASCII
		}
	}
	return false, nonASCII
}

func systemNoticeLevel1Candidate(text string) bool {
	for _, needle := range systemNoticeRawNeedlesASCII {
		if strings.Contains(text, needle) {
			return true
		}
	}
	if len(text) <= 256 && isNoticeLinePrefixCandidate(text) {
		return true
	}
	hit, nonASCII := scanNoticeASCIIAndNonASCII(text)
	if hit {
		return true
	}
	if !nonASCII {
		return false
	}
	for _, group := range systemNoticeRawGroupsNonASCII {
		if strings.IndexByte(text, group.lead) < 0 {
			continue
		}
		for _, needle := range group.needles {
			if strings.Contains(text, needle) {
				return true
			}
		}
		if group.cased {
			return true
		}
	}
	return false
}

func mayContainSystemNotice(text string) bool {
	if len(text) < 12 {
		return false
	}
	if len(text) <= systemNoticeMaxScanBytes {
		return mayContainSystemNoticeBounded(text)
	}
	found := false
	forEachNoticeScanRegion(text, func(start, end int) bool {
		if mayContainSystemNoticeBounded(text[start:end]) {
			found = true
			return false
		}
		return true
	})
	return found
}

func mayContainSystemNoticeBounded(text string) bool {
	if len(text) < 12 {
		return false
	}
	// A clipped line in a mixed message may contain only the anchor, not
	// the longer fast-path marker. Test line prefixes within this already
	// bounded region, without splitting or retaining the surrounding text.
	if !systemNoticeLevel1Candidate(text) {
		// A split anchor can span a whitespace run. Examine only the
		// first 128 bytes at each non-empty line boundary. Discard long
		// lines before attempting normalization, including inline base64.
		for s := text; ; {
			n := strings.IndexByte(s, '\n')
			if n < 0 {
				n = len(s)
			}
			if n > 0 && n <= systemNoticeMaxLineBytes && strings.TrimSpace(s[:n]) != "" &&
				isNoticeLinePrefixCandidate(s[:min(len(s), 128)]) {
				break
			}
			if n == len(s) {
				return false
			}
			s = s[n+1:]
		}
	}
	return systemNoticeLookup.containsNormalized(text)
}

func splitNoticeSentences(body string) []string {
	runes := []rune(body)
	var out []string
	start := 0
	for i, r := range runes {
		cut := false
		switch r {
		case '。', '！', '？', '।', '۔':
			cut = true
		case '.', '!', '?':
			cut = i+1 >= len(runes) || unicode.IsSpace(runes[i+1])
		}
		if cut {
			if s := strings.TrimSpace(string(runes[start : i+1])); s != "" {
				out = append(out, s)
			}
			start = i + 1
		}
	}
	if start < len(runes) {
		if s := strings.TrimSpace(string(runes[start:])); s != "" {
			out = append(out, s)
		}
	}
	return out
}

const (
	systemNoticeMaxScanBytes      = 256 * 1024
	systemNoticeHeadScanBytes     = 96 * 1024
	systemNoticeTailScanBytes     = 96 * 1024
	systemNoticeInteriorScanBytes = systemNoticeMaxScanBytes - systemNoticeHeadScanBytes - systemNoticeTailScanBytes
	systemNoticeMaxLineBytes      = 16 * 1024
	maxAttachmentReferenceBytes   = 4096
)

var (
	systemNoticePrefixByRune    map[rune][]systemNoticePrefix
	systemNoticeAnchorPrefixSet map[string]struct{}
	systemNoticePrefixFirstByte [256]bool
)

func initSystemNoticeLineIndex() {
	systemNoticePrefixByRune = make(map[rune][]systemNoticePrefix, 64)
	systemNoticeAnchorPrefixSet = make(map[string]struct{}, len(systemNoticePrefixList))
	for _, pm := range systemNoticePrefixList {
		r, _ := utf8.DecodeRuneInString(pm.anchor)
		systemNoticePrefixByRune[r] = append(systemNoticePrefixByRune[r], pm)
		systemNoticeAnchorPrefixSet[pm.anchor] = struct{}{}
		if len(pm.anchor) > 0 {
			systemNoticePrefixFirstByte[pm.anchor[0]] = true
		}
	}
	for tag := range systemNoticeLangTagOnly {
		if len(tag) > 0 {
			systemNoticePrefixFirstByte[tag[0]] = true
		}
	}
	systemNoticePrefixFirstByte['['] = true
	systemNoticePrefixFirstByte[0xE3] = true
}

func isRegexSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

func consumeNoticeQuoteToken(s string) (string, bool) {
	if s == "" {
		return s, false
	}
	if s[0] == '>' {
		return s[1:], true
	}
	rest := ""
	switch {
	case len(s) >= 9 && matchASCIIFoldAt(s, 0, "assistant"):
		rest = s[9:]
	case strings.HasPrefix(s, "助手"):
		rest = s[6:]
	default:
		return s, false
	}
	j := 0
	for j < len(rest) && isRegexSpaceByte(rest[j]) {
		j++
	}
	rest = rest[j:]
	if strings.HasPrefix(rest, ":") {
		return rest[1:], true
	}
	if strings.HasPrefix(rest, "：") {
		return rest[3:], true
	}
	return s, false
}

func trimNoticeQuotePrefix(s string) string {
	s = strings.TrimSpace(s)
	for iter := 0; iter < 64 && len(s) > 0; iter++ {
		i := 0
		for i < len(s) && isRegexSpaceByte(s[i]) {
			i++
		}
		next, ok := consumeNoticeQuoteToken(s[i:])
		if !ok {
			return s
		}
		s = strings.TrimSpace(next)
	}
	return s
}

func startsWithNoticeLangTagCandidate(s string) bool {
	if len(s) == 0 {
		return false
	}
	return s[0] == '[' || (len(s) >= 3 && s[0] == 0xE3 && s[1] == 0x80 && s[2] == 0x90)
}

func normalizeNoticeAnchorPrefix(s string) (string, bool) {
	var buf [64]byte
	n := 0
	runes := 0
	inSpace := false
	for i := 0; i < len(s) && runes < 12; {
		c := s[i]
		if c < utf8.RuneSelf {
			i++
			switch c {
			case ' ', '\t', '\n', '\v', '\f', '\r':
				if !inSpace && n > 0 {
					buf[n] = ' '
					n++
					runes++
				}
				inSpace = true
				continue
			}
			inSpace = false
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[n] = c
			n++
			runes++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if unicode.IsSpace(r) {
			if !inSpace && n > 0 {
				buf[n] = ' '
				n++
				runes++
			}
			inSpace = true
			continue
		}
		inSpace = false
		n += utf8.EncodeRune(buf[n:], unicode.ToLower(r))
		runes++
	}
	if runes < 12 {
		return "", false
	}
	return string(buf[:n]), true
}

func isNoticeLinePrefixCandidate(line string) bool {
	if len(line) == 0 || len(line) > systemNoticeMaxLineBytes {
		return false
	}
	s := trimNoticeQuotePrefix(line)
	if len(s) == 0 {
		return false
	}
	c := s[0]
	if c < utf8.RuneSelf {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !systemNoticePrefixFirstByte[c] {
			return false
		}
	} else if !systemNoticePrefixFirstByte[c] {
		return false
	}
	if startsWithNoticeLangTagCandidate(s) {
		return true
	}
	anchor, ok := normalizeNoticeAnchorPrefix(s)
	if !ok {
		return false
	}
	_, hit := systemNoticeAnchorPrefixSet[anchor]
	return hit
}

// forEachNoticeScanRegion yields bounded candidate regions [start, end) of a
// payload larger than systemNoticeMaxScanBytes. Head and tail windows cover the
// spans downstream limitScanText/limitScanTextExact sample; interior lines whose
// unquoted prefix matches a notice anchor are included up to a fixed byte budget.
func forEachNoticeScanRegion(text string, fn func(start, end int) bool) {
	n := len(text)
	headEnd := min(n, systemNoticeHeadScanBytes)
	if headEnd < n {
		limit := min(n, headEnd+256)
		if k := strings.IndexByte(text[headEnd:limit], '\n'); k >= 0 {
			headEnd += k + 1
		}
	}
	tailStart := max(headEnd, n-systemNoticeTailScanBytes)
	if tailStart > headEnd {
		lower := max(headEnd, tailStart-256)
		if k := strings.LastIndexByte(text[lower:tailStart], '\n'); k >= 0 {
			tailStart = lower + k + 1
		}
	}
	if headEnd > 0 && !fn(0, headEnd) {
		return
	}
	budget := systemNoticeInteriorScanBytes
	pos := headEnd
	candStart := -1
	candEnd := -1
	flush := func() bool {
		if candStart < 0 {
			return true
		}
		budget -= candEnd - candStart
		start, end := candStart, candEnd
		candStart, candEnd = -1, -1
		return fn(start, end)
	}
	for pos < tailStart && budget > 0 {
		rel := strings.IndexByte(text[pos:tailStart], '\n')
		lineEnd := tailStart
		nextPos := tailStart
		if rel >= 0 {
			lineEnd = pos + rel
			nextPos = lineEnd + 1
		}
		line := text[pos:lineEnd]
		if len(line) <= systemNoticeMaxLineBytes && (isNoticeLinePrefixCandidate(line) || (candStart >= 0 && strings.TrimSpace(line) == "")) {
			if candStart < 0 {
				if nextPos-pos > budget {
					break
				}
				candStart = pos
			}
			if nextPos-candStart > budget {
				_ = flush()
				return
			}
			candEnd = nextPos
		} else if candStart >= 0 {
			if !flush() || budget <= 0 {
				return
			}
		}
		pos = nextPos
	}
	if candStart >= 0 && !flush() {
		return
	}
	if tailStart < n {
		fn(tailStart, n)
	}
}

// StripSystemNotice removes this site's own fixed multilingual anti-reverse-engineering
// notice (full text, individual language lines/sentences, clause prefixes, or
// client-truncated notice lines) when frameworks echo it back into current or
// historical context. Text outside the fixed notice is preserved verbatim.
// Work is hard-bounded to systemNoticeMaxScanBytes even on multi-MB tool outputs.
func StripSystemNotice(text string) string {
	if len(text) < 12 {
		return text
	}
	if len(text) <= systemNoticeMaxScanBytes {
		if !mayContainSystemNoticeBounded(text) {
			return text
		}
		stripped, _ := stripSystemNoticeCore(text)
		return stripped
	}
	type noticeEdit struct {
		start, end int
		repl       string
	}
	var edits []noticeEdit
	candidate := false
	forEachNoticeScanRegion(text, func(start, end int) bool {
		region := text[start:end]
		if !mayContainSystemNoticeBounded(region) {
			return true
		}
		candidate = true
		stripped, changed := stripSystemNoticeCore(region)
		if changed || stripped != region {
			edits = append(edits, noticeEdit{start: start, end: end, repl: stripped})
		}
		return true
	})
	if !candidate || len(edits) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	trailingNL := 0
	writePiece := func(piece string) {
		if piece == "" {
			return
		}
		leadingNL := 0
		for leadingNL < len(piece) && piece[leadingNL] == '\n' {
			leadingNL++
		}
		if trailingNL > 0 && leadingNL > 0 && trailingNL+leadingNL > 2 {
			drop := min(leadingNL, trailingNL+leadingNL-2)
			piece = piece[drop:]
			leadingNL -= drop
		}
		if piece == "" {
			return
		}
		b.WriteString(piece)
		if leadingNL == len(piece) {
			trailingNL += leadingNL
			return
		}
		trailingNL = 0
		for i := len(piece) - 1; i >= 0 && piece[i] == '\n'; i-- {
			trailingNL++
		}
	}
	pos := 0
	for _, edit := range edits {
		writePiece(text[pos:edit.start])
		writePiece(edit.repl)
		pos = edit.end
	}
	writePiece(text[pos:])
	return strings.TrimSpace(b.String())
}

func replaceSystemNoticeFragments(text string) string {
	return systemNoticeFragments.strip(text)
}

func stripSystemNoticeCore(text string) (string, bool) {
	changed := false
	// Match whole clipped lines first. Removing a complete sentence first
	// leaves the preceding language tag and the clipped remainder detached,
	// which can then be mistaken for a new user task on the next turn.
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if len(line) < 20 || len(line) > systemNoticeMaxLineBytes {
			continue
		}
		if !startsWithNoticeLangTagCandidate(trimNoticeQuotePrefix(line)) {
			continue
		}
		trimmed := strings.TrimSpace(systemNoticeQuoteRe.ReplaceAllString(strings.TrimSpace(line), ""))
		if !systemNoticeLangTagRe.MatchString(trimmed) && !(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
			continue
		}
		if isClippedNoticeLine(trimmed) {
			lines[i] = ""
			changed = true
		}
	}
	if changed {
		text = strings.Join(lines, "\n")
	}
	// A quoted notice is frequently a large block between unrelated code.
	// Don't run the multilingual fragment expression over the entire payload
	// after all candidate lines have already been removed.
	stripped := text
	if !changed || mayContainSystemNoticeBounded(text) {
		stripped = replaceSystemNoticeFragments(text)
		changed = changed || stripped != text
	}
	if changed || mayContainSystemNoticeBounded(stripped) {
		lines := strings.Split(stripped, "\n")
		kept := make([]string, 0, len(lines))
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if !isNoticeLinePrefixCandidate(trimmed) {
				kept = append(kept, line)
				continue
			}
			probe := normalizeSystemNoticeText(systemNoticeQuoteRe.ReplaceAllString(trimmed, ""))
			probe = strings.TrimSpace(strings.TrimRight(probe, ".…"))
			if changed {
				if _, orphanTag := systemNoticeLangTagOnly[probe]; orphanTag {
					continue
				}
			}
			truncated := false
			if utf8.RuneCountInString(probe) >= 20 {
				r0, _ := utf8.DecodeRuneInString(probe)
				for _, pm := range systemNoticePrefixByRune[r0] {
					if strings.HasPrefix(probe, pm.anchor) && strings.HasPrefix(pm.full, probe) {
						truncated = true
						break
					}
				}
			}
			if !truncated {
				kept = append(kept, line)
			}
		}
		stripped = strings.Join(kept, "\n")
	}
	stripped = systemNoticeNewlinesRe.ReplaceAllString(stripped, "\n\n")
	return strings.TrimSpace(stripped), changed
}

func isClippedNoticeLine(text string) bool {
	probe := strings.TrimSpace(strings.TrimRight(normalizeSystemNoticeText(text), ".…"))
	if utf8.RuneCountInString(probe) < 20 {
		return false
	}
	r0, _ := utf8.DecodeRuneInString(probe)
	for _, pm := range systemNoticePrefixByRune[r0] {
		if strings.HasPrefix(probe, pm.anchor) && strings.HasPrefix(pm.full, probe) {
			return true
		}
	}
	return false
}
