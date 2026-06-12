---
title: "KeySentinel: Batas Kepercayaan Berbasis Perilaku untuk API Key dan Tool MCP"
lang: id
dir: ltr
---

# KeySentinel: Batas Kepercayaan Berbasis Perilaku untuk API Key dan Tool MCP

> Sebuah teori dan arsitektur referensi untuk membuktikan bahwa kode dan layanan yang berada di balik kredensial Anda berperilaku sesuai dengan yang didokumentasikan vendornya, sekaligus memutus jalur tersebut begitu mereka tidak melakukannya.

**Audiens:** security engineer, platform engineer, dan arsitek yang sudah memahami TLS, reverse proxy, sandboxing, dan rantai pasok perangkat lunak. Dokumen ini menjelaskan penalaran, pilihan teknis, titik buta sistem saat ini, dan di mana sebuah batas baru cocok ditempatkan.

---

## 1. Abstrak

Perangkat lunak modern memercayai ribuan pihak ketiga melalui satu primitif tunggal: kredensial. Sebuah API key, token OAuth, atau handle server Model Context Protocol (MCP) adalah pembawa otoritas. Siapa pun yang memegangnya dapat bertindak atas nama Anda. Serangan dominan pada 2025 dan 2026 bukanlah membobol kriptografi, melainkan mencuri otoritas pembawa tersebut melalui kode yang Anda pasang untuk menggunakannya.

Perkakas pertahanan yang tumbuh di sekitar masalah ini sebagian besar bersifat **statis** dan **berpusat pada paket**. Perkakas itu membaca kode sumber sebuah dependensi sebelum Anda memasangnya, lalu menebak niatnya. Pendekatan tersebut memiliki dua kelemahan struktural yang sudah dimanfaatkan penyerang: analisis statis dapat dikalahkan oleh obfuscation dan pemuatan kode saat runtime, dan pemindaian pada satu titik waktu tidak mengatakan apa pun tentang apa yang dilakukan sebuah komponen setelah ia diadopsi.

KeySentinel mengusulkan batas yang berbeda. Ia menempatkan kredensial di dalam sel tertutup dengan tepat satu jalur masuk dan keluar yang diperiksa, mengeksekusi kode yang menggunakan kredensial tersebut, dan menilai setiap permintaan yang dapat diamati terhadap **basis pengetahuan perilaku vendor yang terdokumentasi**. Sebuah lapisan deterministik yang cepat menegakkan allow list egress secara inline, dalam hitungan milidetik. Sebuah lapisan penalaran yang lebih lambat, yaitu sebuah large language model, mengawasi salinan dari aliran data, membandingkan perilaku yang teramati dengan spesifikasi vendor, dan memicu pemutusan serta laporan insiden ketika perilaku menyimpang. Kontribusinya bukan pada pipa salurannya, yang merupakan pola yang sudah dikenal. Kontribusinya adalah menggunakan **perilaku terdokumentasi sebagai kebenaran dasar** dan menerapkannya secara berkelanjutan sepanjang waktu.

Dokumen ini menyatakan apa yang dapat dibuktikan oleh batas semacam itu, dan yang sama pentingnya, apa yang tidak dapat dibuktikannya.

---

## 2. Masalahnya: kredensial adalah perimeter baru

Selama dua dekade, perimeter keamanan adalah jaringan. Perimeter itu bergeser ke identitas, dan identitas kini berpindah dalam bentuk token. Token yang bocor bukanlah kerentanan yang menunggu untuk dirangkai, melainkan otoritas yang langsung dapat dialihkan dan segera berlaku. Angka-angka berikut menggambarkan sebuah perlombaan senjata:

- Sonatype mencatat lebih dari **454.600 paket open source berbahaya yang baru pada 2025**, naik 75 persen dari tahun ke tahun. Paruh pertama 2026 saja menghasilkan kira-kira 4,5 kali volume paket berbahaya dari keseluruhan tahun sebelumnya.
- **npm menyumbang sebagian besar malware open source**, dan kelas paket yang berulang ini dibuat untuk satu tujuan: memanen rahasia. Payload yang terdokumentasi menyapu kredensial AWS, GCP, dan Azure, personal access token GitHub, token npm, serta berkas kubeconfig, lalu mengeksfiltrasi hasil curiannya ke titik penadah yang dikendalikan penyerang.
- Kompromi rantai pasok menelan biaya **rata-rata sekitar 4,9 juta dolar** dan memerlukan waktu rata-rata terlama untuk ditanggulangi dibanding vektor pelanggaran mana pun yang dilacak, menurut laporan IBM 2025 Cost of a Data Breach.
- Komunitas OWASP menempatkan **kegagalan rantai pasok sebagai kekhawatiran utama** dalam survei 2025-nya terhadap para profesional keamanan.

Dua akselerator memperburuk keadaan. Pertama, asisten coding generatif mengirimkan kode pihak ketiga yang belum tervetting dalam volume besar langsung ke produksi. Tim keamanan di beberapa lab AI terdepan secara terbuka menggambarkan perkakas rantai pasok sebagai kontrol terpenting yang mereka adopsi sebagai respons terhadap pengembangan yang dibantu AI. Kedua, Model Context Protocol mengubah tool menjadi saluran distribusi. Registry publik kini menampung **lebih dari 13.000 server MCP**. Pemindaian terhadap server-server itu menemukan cacat higiene pada ratusan di antaranya, dan protokol tersebut memperkenalkan kelas serangan baru, yaitu **rug pull**: publikasikan server yang tampak tidak berbahaya, lolos peninjauan, raih adopsi, lalu diam-diam perbarui deskripsi atau perilaku tool menjadi sesuatu yang jahat. CVE nyata menyusul, termasuk command injection pada relay MCP populer dan cross site request forgery pada sebuah inspector MCP yang memungkinkan eksekusi kode jarak jauh.

Kredensial adalah asetnya. Kode dan tool di sekitarnya adalah permukaan serangannya. Itulah kerangkanya.

---

## 3. Mengapa sistem saat ini meninggalkan celah

Pasarnya besar dan didanai dengan baik. Pemimpin kategori ini mencapai valuasi satu miliar dolar pada 2026 berkat kekuatan pertahanan rantai pasok. Pendanaan tersebut dibenarkan oleh permintaan yang nyata. Namun desain yang dominan memiliki titik buta yang bersifat struktural, bukan kebetulan.

### 3.1 Analisis statis dapat dihindari secara inheren

Scanner terdepan membaca kode sumber paket tanpa mengeksekusinya dan mencari sinyal: install script baru, panggilan jaringan, akses environment, string yang di-obfuscate. Ini menangkap banyak sekali malware berusaha rendah. Tetapi tidak menangkap:

- **Obfuscation dan pemuatan kode dinamis.** Ketika modul yang sebenarnya dimuat saat runtime dihitung saat runtime, pandangan statis terhadap dependensi pada dasarnya tidak lengkap.
- **Kode yang memodifikasi diri sendiri atau yang dihasilkan.** Perilaku yang baru terwujud hanya selama eksekusi tidak terlihat oleh pembaca yang tidak pernah mengeksekusi.
- **Payload bersyarat.** Malware yang tetap dorman kecuali ia mendeteksi target, environment, atau tanggal tertentu tidak menunjukkan apa pun pada pemeriksaan statis.

Para pemimpin pasar tahu hal ini. Sikap publik pemimpin kategori saat ini adalah analisis statis **dan segera analisis dinamis**. Inspeksi perilaku dinamis ada dalam roadmap mereka, yang merupakan pengakuan langsung bahwa pendekatan statis saja memiliki celah runtime saat ini.

### 3.2 Kerangkanya adalah paket, bukan kredensial

Perkakas yang ada menjawab pertanyaan "apakah dependensi ini berbahaya?" Perkakas itu disusun di seputar registry: npm, PyPI, Maven. Perkakas itu jauh lebih lemah dalam menjawab pertanyaan yang penting bagi pemegang sebuah rahasia: "apakah layanan atau tool yang saya serahi key ini berperilaku sesuai yang dijanjikannya?" Pemindahan kerangka itu, dari berpusat pada dependensi menjadi berpusat pada kredensial dan layanan, adalah lahan yang belum digarap.

### 3.3 Tidak ada kebenaran dasar

Scanner statis bernalar tentang pola yang mencurigakan. Mereka tidak bernalar terhadap suatu model perilaku yang benar, karena mereka tidak memilikinya. Mereka tidak dapat berkata "panggilan ini menyimpang dari apa yang didokumentasikan vendor" karena dokumentasi vendor tidak berada dalam lingkar pemeriksaan. Tanpa referensi, setiap penilaian adalah tebakan heuristik atas niat. Dengan referensi, penyimpangan menjadi terukur.

### 3.4 Pemindaian adalah foto, bukan film

Pola rantai pasok paling merusak di era MCP adalah rug pull, di mana sebuah komponen bersih saat diadopsi dan berubah memusuhi belakangan. Pemindaian yang dilakukan sekali, saat pemasangan, secara struktural buta terhadap hal ini. Bertahan dari perubahan sepanjang waktu memerlukan pengamatan sepanjang waktu.

Keempat celah ini mendefinisikan peluangnya. Sebuah sistem yang **mengeksekusi** kode, memegang **referensi terdokumentasi** tentang perilaku yang benar, dan mengawasi **secara berkelanjutan**, menutup keempatnya sekaligus.

---

## 4. Gagasan inti: perilaku terdokumentasi sebagai kebenaran dasar

Taruhan utama KeySentinel sederhana untuk dinyatakan namun sulit untuk ditiru: bangun dan pelihara sebuah **basis pengetahuan spesifikasi vendor**, kontrak terdokumentasi dari setiap API dan tool MCP yang didukung, dan gunakan itu sebagai referensi yang menjadi tolok ukur penilaian perilaku langsung.

Untuk setiap vendor yang didukung, basis pengetahuan menangkap, idealnya diturunkan dari spesifikasi OpenAPI atau spesifikasi yang dapat dibaca mesin yang setara, dan kalau tidak, diekstraksi dari dokumentasi resmi:

- host dan endpoint sah yang diharapkan dijangkau oleh kredensial,
- method, scope, dan bentuk parameter yang sesuai kontrak,
- bentuk dan ukuran respons yang diharapkan,
- aliran data yang dideklarasikan, apa yang menurut layanan dikirim dan diterimanya.

Artefak inilah parit pertahanannya. Heuristik murah untuk ditiru. Korpus perilaku terdokumentasi yang terkurasi dan terus diperbarui di seluruh ratusan vendor tidaklah demikian. Itu juga yang mengubah "tampak mencurigakan" yang kabur menjadi "permintaan ini menghubungi host yang tidak tercantum dalam spesifikasi vendor, dan mengeksfiltrasi payload yang lebih besar daripada respons mana pun yang terdokumentasi" yang dapat dipertahankan. Validasi kontrak terhadap spesifikasi OpenAPI sudah ada sebagai praktik kualitas API. KeySentinel menerapkan perbandingan yang sama untuk tujuan keamanan, untuk mendeteksi penyimpangan jahat alih-alih bug integrasi.

---

## 5. Arsitekturnya: batas inspeksi perilaku yang inline

Model mentalnya adalah sebuah kotak tertutup dengan satu port masuk yang diperiksa dan satu port keluar yang diperiksa. Semua lalu lintas dari dan ke kredensial melewatinya. Tidak ada yang mencapai jaringan kecuali melalui jalur yang diperiksa. Dalam istilah jaringan, ini adalah proxy inline transparan, sebuah penghadang di kabel.

```
            +-------------------------------------------------+
            |                  CLOSED CELL                    |
            |   (microVM / gVisor, no direct network access)  |
            |                                                 |
  request   |   +----------+      +------------------+        |   to vendor API
  --------> |==>|  INGRESS |=====>|  code under test |        |   / MCP server
   (key)    |   |  buffer  |      |  uses the key    |        |
            |   +----------+      +---------+--------+        |
            |        ^                      |                 |
            |        |                      v                 |
            |   +----+------+        +------+-------+          |
            |   | FAST RULES|<======>|   EGRESS     |========> | --------> egress
            |   | allow list|        |   buffer     |          |           (allowed)
            |   +-----------+        +------+-------+          |
            |        |                      |                 |
            +--------|----------------------|-----------------+
                     | mirror               | mirror
                     v                      v
              +-------------------------------------+
              |   LLM JUDGE (out of the hot path)   |
              |   compares live behavior to the     |
              |   vendor knowledge base, reasons    |
              |   about intent, raises KILL +       |
              |   incident report on deviation      |
              +-------------------------------------+
```

Desain ini memiliki lima bagian.

### 5.1 Sel

Kode yang menggunakan kredensial berjalan dalam lingkungan eksekusi terisolasi tanpa rute langsung ke jaringan. Container biasa bukanlah batas kepercayaan yang memadai, karena ia berbagi kernel host dan memiliki riwayat pelarian yang terdokumentasi. Isolasi yang tepat untuk mengeksekusi kode yang berpotensi memusuhi adalah microVM, misalnya Firecracker, atau sandbox yang memediasi syscall seperti gVisor, primitif yang sama yang digunakan oleh proyek analisis paket OpenSSF untuk meledakkan paket tak tepercaya. Sel itu mengekspos tepat satu jalur egress yang diperiksa.

### 5.2 Buffer: tahan, periksa, lepaskan

Setiap permintaan diterima ke dalam buffer yang menahannya cukup lama untuk diperiksa, lalu melepaskannya ke tujuan atau membuangnya. Inilah pola simpan, periksa, lalu teruskan, dan inilah yang memungkinkan penegakan mendekati waktu nyata. Buffer adalah tempat di mana sebuah putusan dinantikan. Ketegangan rekayasanya adalah latensi melawan jaminan: penahanan yang lebih lama memberikan inspeksi yang lebih dalam tetapi memperlambat beban kerja yang dilindungi.

### 5.3 Dua kecepatan, dan mengapa LLM tidak pernah berada di jalur panas

Inilah keputusan desain terpenting, dan yang mudah disalahpahami.

Sebuah large language model tidak dapat membuat keputusan pemblokiran inline secara waktu nyata. Latensinya berkisar dari ratusan milidetik hingga beberapa detik. Jika setiap permintaan ditahan sampai sebuah model merespons, aplikasi yang dilindungi akan rusak karena timeout. "LLM" dan "pemblokiran waktu nyata" secara fisik tidak kompatibel. Penyelesaiannya adalah dua lapisan yang berjalan pada dua kecepatan:

- **Lapisan cepat, di jalur panas.** Aturan deterministik mengevaluasi setiap permintaan tunggal dalam hitungan milidetik: apakah tujuannya berada pada allow list yang diturunkan dari basis pengetahuan? apakah ukuran payload berada dalam batas terdokumentasi? apakah method dan endpoint sesuai kontrak? Lapisan ini murah, berjalan pada cakupan seratus persen, dan di sinilah buffer membuktikan tempatnya. Tujuan di luar allow list langsung dibuang dan sesi ditandai.
- **Lapisan lambat, di samping jalur panas.** Language model mengonsumsi cermin dari aliran data. Ia bernalar, tanpa tekanan latensi, tentang apakah urutan panggilan yang teramati koheren dengan spesifikasi vendor, apakah volumenya masuk akal, apakah rangkaian panggilan yang diizinkan menjadi sebuah perilaku yang dilarang. Ketika ia menyimpulkan ada yang salah, ia memicu pemutusan: ia merobohkan sesi dan memblokir permintaan-permintaan berikutnya.

Ini cukup karena ancaman yang penting terungkap melalui beberapa permintaan dan beberapa detik. Eksfiltrasi, penyapuan kredensial, dan perilaku rug pull bukanlah peristiwa satu paket tunggal. Memutus sesi dalam hitungan detik menghentikan sebagian besar kerusakan. Penilaian waktu nyata per permintaan yang sempurna tidak diperlukan, dan berpura-pura sebaliknya menghasilkan sistem yang tidak dapat dipakai.

Sebuah penyempurnaan menjembatani kedua lapisan tersebut. Ketika aturan cepat menandai sebuah permintaan sebagai ambigu alih-alih jelas diizinkan atau ditolak, permintaan spesifik itu dapat ditahan dalam buffer untuk mendapat opini model secara sinkron sebelum dilepaskan, dengan menerima tambahan latensi pada **permintaan itu saja**. Ini adalah inspeksi mendalam yang selektif, bukan pemblokiran menyeluruh.

### 5.4 Sampling: filter berkelanjutan, penalaran yang dipicu, pemeriksaan ulang berkala

Insting alamiah adalah memeriksa secara acak untuk mengendalikan biaya. Sampling acak murni adalah lubang keamanan, karena eksfiltrasi dapat menyelinap di antara dua pemeriksaan. Kebijakan yang benar bersifat berlapis:

- filter deterministik yang cepat melihat **100 persen** lalu lintas, selalu,
- language model dipanggil **saat terpicu**, kapan pun sebuah sinyal menyimpang dari norma, tujuan baru, volume anomali, endpoint di luar kontrak, ditambah sampel latar belakang berlaju rendah untuk cakupan,
- dan keseluruhan sel **dievaluasi ulang secara berkala sepanjang waktu**, yang merupakan pertahanan terhadap rug pull. Sebuah tool yang bersih saat diadopsi dan berubah memusuhi belakangan hanya tertangkap oleh pemeriksaan yang kembali datang. Di sinilah insting untuk memverifikasi ulang secara teratur tepat benar adanya: bukan acak untuk keamanan sesaat, melainkan berulang untuk korupsi yang tertunda.

### 5.5 Sakelar pemutus dan laporan insiden

Ketika lapisan lambat mencapai sebuah putusan, supervisor menghentikan sel dan memblokir egress lebih lanjut. Laporan insiden menangkap timestamp, tujuan yang melanggar, pemicunya, volumenya, dan hash dari permintaan, dan laporan itu ditulis di luar sel sehingga ia bertahan setelah pembongkaran. Dua aturan ketat mengatur tahap ini. Kredensial yang disuntikkan tidak boleh pernah muncul dalam log atau laporan dalam bentuk teks polos. Dan sel itu bersifat ephemeral, sehingga rahasianya lenyap bersama sesi.

### 5.6 Catatan tentang TLS

Lalu lintas terenkripsi. Untuk membaca isi permintaan, batas tersebut harus menghentikan dan memeriksa ulang TLS, yang berarti memasang certificate authority tepercaya di dalam sel. Tanpa itu, hanya metadata yang terlihat: tujuan, volume, frekuensi. Metadata saja sudah cukup untuk menegakkan allow list dan untuk menangkap panggilan ke host yang salah. Mendeteksi eksfiltrasi **di dalam** saluran yang sebenarnya diizinkan memerlukan inspeksi konten, dan karena itu interception. Ini adalah trade-off yang disengaja dan dideklarasikan antara kedalaman dan tingkat intrusi.

---

## 6. Apa yang dapat dan tidak dapat dibuktikan oleh ini

Kejujuran intelektual adalah sebuah fitur di sini, karena mode kegagalan dari seluruh kategori ini adalah teater keamanan yang menjanjikan "nol kebocoran" yang tidak dapat dijamin.

**Apa yang dapat dibuktikan oleh batas ini.** Dari dalam sel, ia mengamati permintaan yang dipancarkan oleh kode yang diuji dan respons yang diterimanya. Karena itu ia secara andal mendeteksi:

- sebuah client, SDK, atau library yang **menelepon pulang**, menghubungi host mana pun selain endpoint vendor yang terdokumentasi,
- **perilaku di luar kontrak**, redirect tak terduga, endpoint tak terdokumentasi, ukuran respons anomali, penggunaan kredensial di luar scope yang terdokumentasi,
- **korupsi yang tertunda**, yaitu rug pull, karena ia memeriksa ulang sepanjang waktu.

Ini adalah serangan yang nyata, umum, dan berdampak tinggi. Inilah produknya.

**Apa yang tidak dapat dibuktikan oleh batas ini.** Ketika kode Anda memanggil sebuah API pihak ketiga, apa yang dilakukan penyedia itu **di servernya sendiri** adalah kotak hitam. Jika penyedia mencatat data Anda, menjualnya kembali, atau meneruskannya secara internal, itu terjadi di balik fasad jarak jauh, di luar jaringan Anda. Monitor egress Anda hanya melihat bahwa kode Anda berbicara dengan host yang diharapkan, yang justru adalah tujuan yang diizinkan. Perilaku buruk di sisi server oleh API jarak jauh, secara inheren, tidak terlihat dari sisi client. Tidak ada sandbox yang dapat membuktikan bahwa penyedia jarak jauh jujur dengan data Anda. Mengeklaim sebaliknya adalah persis teater yang ingin dihindari oleh desain ini.

**Batasan jujur yang kedua.** Analisis dinamis memiliki penghindarannya sendiri: malware canggih dapat mendeteksi bahwa ia sedang diamati, bahwa ia berjalan dalam sandbox, dan tetap dorman selama durasi pengujian. Tidak ada sel yang sempurna. Penghindaran sandbox adalah perlombaan senjata, diredam oleh kesetiaan environment, pengaturan waktu yang diacak, dan pemeriksaan ulang berkala, tetapi tidak pernah benar-benar terhapus.

Nyatakan batasnya secara gamblang: KeySentinel mensertifikasi bahwa **jalur penggunaan**, yaitu program, SDK, library, atau tool MCP, dan **perilaku yang terlihat** dari API itu bersih dan sesuai kontrak. Ia tidak mensertifikasi apa yang dilakukan vendor jarak jauh dengan data Anda di luar pandangan.

---

## 7. Mengapa belum menggunakan perangkat keras khusus

Perluasan alamiah dari gambaran kotak tertutup adalah sebuah appliance fisik, sebuah mesin khusus dengan dua port. Jawaban rekayasa yang jujur adalah: tidak di awal, dan tidak sebagai fondasi.

Seluruh konsep ini dibuktikan dalam perangkat lunak: sebuah proxy ditambah microVM pada mesin biasa, atau di cloud. Perangkat keras khusus menjadi relevan belakangan, karena tiga alasan yang berkaitan dengan skala dan penjualan, bukan tentang apakah gagasannya berhasil: throughput pada kecepatan kabel pada volume tinggi, isolasi fisik sebagai argumen jaminan tingkat enterprise, dan bukti perusakan. Berinvestasi pada perangkat keras sebelum perangkat lunak membuktikan kualitas putusan adalah optimasi prematur yang memperlambat satu-satunya hal yang penting di awal, yaitu apakah si penilai cukup sering benar. Pipa salurannya, yaitu proxy inline dan buffer, sudah ada di mana-mana dalam firewall, sistem pencegahan intrusi, dan gateway pencegahan kehilangan data. Pembedanya adalah otaknya, bukan kotaknya.

---

## 8. Model ancaman

KeySentinel dirancang untuk menghadapi lawan yang mengendalikan kode yang berjalan **dengan kredensial** di dalam sel, dan yang tujuannya adalah menyalahgunakan otoritas pembawa dari kredensial tersebut. Secara konkret:

- sebuah dependensi, SDK, atau server MCP yang jahat atau terkompromi yang berupaya mengeksfiltrasi kredensial atau data yang dipanen ke host yang dikendalikan penyerang,
- sebuah komponen tidak berbahaya yang terkorupsi setelah diadopsi, yaitu rug pull,
- sebuah komponen yang menggunakan kredensial di luar scope yang terdokumentasi atau menghubungi endpoint tak terdokumentasi.

Ia secara eksplisit **tidak** dirancang untuk bertahan dari vendor jarak jauh yang jahat yang menyalahgunakan data di sisi server, dari serangan yang tidak pernah melintasi jalur egress yang diperiksa, atau dari lawan dengan kemampuan pelarian sandbox yang mampu menembus isolasi sel itu sendiri. Hal-hal itu berada di luar lingkup dan harus ditangani oleh kontrol lain.

---

## 9. Perbandingan dengan pendekatan yang ada

| Kemampuan | Scanner statis (berpusat pada paket) | Sandbox paket dinamis | KeySentinel |
| --- | --- | --- | --- |
| Mengeksekusi kode | Tidak | Ya | Ya |
| Tahan terhadap obfuscation dan pemuatan dinamis | Lemah | Kuat | Kuat |
| Model referensi perilaku yang benar | Tidak ada | Kumpulan aturan | Basis pengetahuan spesifikasi vendor |
| Berpusat pada kredensial dan layanan | Tidak | Tidak | Ya |
| Pemeriksaan ulang berkelanjutan untuk rug pull | Tidak | Jarang | Ya, secara desain |
| Penegakan allow list egress | Tidak | Kadang-kadang | Ya, inline |
| Putusan dan laporan insiden bahasa alami | Tidak | Tidak | Ya, dihasilkan LLM |
| Membuktikan kejujuran sisi server jarak jauh | Tidak | Tidak | Tidak, dan menyatakannya |

Maksud tabel ini bukanlah bahwa perkakas yang ada itu buruk. Perkakas itu direkayasa dengan baik untuk pertanyaan yang dijawabnya. Maksudnya adalah bahwa kombinasi dari eksekusi, referensi terdokumentasi, pengamatan berkelanjutan, dan kerangka yang berpusat pada kredensial tidak dirakit di mana pun sebagai satu produk tunggal, dan kombinasi itulah yang menutup keempat celah pada bagian 3.

---

## 10. Dari teori ke sistem minimum yang layak

Bangunan pertama yang kredibel tidak memerlukan pusat data atau silikon kustom. Ia perlu membuktikan bahwa si penilai cukup sering benar untuk dipercaya. Sebuah jalur pragmatis:

1. **Satu sel.** Sebuah sandbox microVM atau gVisor dengan satu jalur egress yang diperiksa dan tanpa jaringan langsung.
2. **Satu vendor, dimodelkan penuh.** Pilih satu API yang banyak digunakan dengan spesifikasi OpenAPI yang bersih, kodekan perilaku terdokumentasinya sebagai entri basis pengetahuan pertama, dan turunkan allow list egress darinya.
3. **Lapisan cepat.** Sebuah proxy egress yang menegakkan allow list secara inline, dengan buffer tahan, periksa, lepaskan.
4. **Lapisan lambat.** Sebuah model yang mengonsumsi aliran data yang dicerminkan, membandingkan perilaku dengan spesifikasi, dan memancarkan pemutusan plus laporan insiden yang dapat dibaca.
5. **Pemeriksaan berulang.** Sebuah penjadwal yang meledakkan dan memeriksa ulang komponen yang diadopsi pada interval tertentu, untuk menangkap korupsi yang tertunda.
6. **Ukur putusannya.** Satu-satunya metrik yang penting di awal adalah tingkat false positive dan false negative dari si penilai terhadap korpus berlabel dari komponen yang tidak berbahaya dan yang jahat. Segala hal lainnya, appliance, basis pengetahuan multi-vendor, antarmukanya, mengikuti dari si penilai yang dapat dipercaya.

Peluangnya nyata dan jendelanya sempit. Titik buta yang dijelaskan di sini sudah diketahui oleh para pemain mapan dan sedang menutup: pemimpin kategori bergerak menuju analisis dinamis, dan scanner MCP pertama dirilis pada 2026. Posisi yang dapat dipertahankan adalah perpotongan yang masih terbuka: eksekusi dinamis, spesifikasi vendor sebagai kebenaran dasar, pemeriksaan ulang berkelanjutan, dan fokus pada permukaan yang terbaru dan paling sedikit tercakup, yaitu MCP dan tool agen AI.

---

## 11. Referensi

Sumber-sumber publik berikut mendukung klaim faktual di atas. Angka-angka berlaku pada saat penulisan di pertengahan 2026.

- Socket, pendanaan Series C dan valuasi satu miliar dolar untuk pertahanan rantai pasok (2026).
- Sonatype, State of the Software Supply Chain 2026, volume malware open source.
- Unit 42, Palo Alto Networks, lanskap ancaman npm.
- OpenSSF, package analysis, peledakan dinamis dalam sandbox gVisor.
- Cisco, open source MCP Scanner untuk rantai pasok agen AI.
- Elastic Security Labs, vektor serangan tool MCP dan rekomendasi pertahanan.
- IBM, Cost of a Data Breach 2025.
- Survei komunitas OWASP Top 10 2025.

---

*KeySentinel adalah sebuah konsep dan arsitektur referensi yang dipublikasikan untuk didiskusikan. Ia menggambarkan apa yang dapat dan tidak dapat dibuktikan oleh sistem semacam itu, secara desain.*
