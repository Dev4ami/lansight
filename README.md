# lansight

Friendly LAN scanner & dashboard untuk home network. Tahu siapa saja yang lagi tersambung ke Wi-Fi rumah — IP, MAC, vendor, hostname, port terbuka — semua tersaji di satu halaman responsif yang juga enak dibuka dari HP.

## Fitur

- **Auto subnet detection** — deteksi `/24` dari local IP
- **Multi-source discovery** — TCP probe, NetBIOS, mDNS, SSDP/UPnP, ARP table
- **MAC + vendor lookup** — full IEEE OUI database ter-embed (~40rb prefix)
- **MAC dari SSDP UUID & NBSTAT** — tetap dapat MAC walau ARP tidak accessible
- **Randomized MAC detection** — flag merah untuk MAC privacy-randomized
- **OS guess via ICMP TTL** — tebak OS (Windows / Linux / Apple / Android / Router·IoT) dari TTL reply + pola port + vendor
- **Latensi per-device** — RTT dari ICMP echo (fallback TCP connect)
- **Web dashboard** — card layout mobile-first, search & filter, auto-refresh 5 detik
- **Login password (opsional)** — gate dashboard di balik password via `LANSIGHT_PASSWORD`, cookie sesi HttpOnly
- **Background scan** tiap 20 detik

> **Catatan ICMP:** tebakan OS via TTL & latensi ICMP butuh raw socket (`CAP_NET_RAW`). `docker-compose.yml` sudah set `cap_add: [NET_RAW]`. Tanpa privilege itu, app tetap jalan — otomatis fallback ke probe TCP-only (tanpa TTL/OS guess).

## Penyimpanan data

Proyek ini tidak menggunakan PostgreSQL, MySQL, SQLite, atau Redis. Riwayat perangkat,
label, catatan, dan perubahan status online/offline disimpan sebagai JSON di
`DATA_DIR/devices.json`. Default saat menjalankan binary lokal adalah `./data/devices.json`;
di image Docker lokasi tersebut adalah `/data/devices.json`.

Compose memasang direktori host `LANSIGHT_DATA_DIR` ke `/data`. Default `./data`
tetap kompatibel dengan konfigurasi lama. Untuk Coolify, gunakan path host absolut
yang tetap, misalnya `/data/lansight`, supaya lokasi data tidak bergantung pada
direktori checkout. Jika sudah ada deployment, gunakan direktori data lamanya;
mengubah path mount tidak otomatis memindahkan data.

Jalankan **satu instance** untuk satu folder data; penyimpanan JSON ini tidak memakai
locking antarproses. Restart/redeploy mempertahankan riwayat selama mount yang sama
digunakan. Sesi login berada di memory dan akan hilang saat restart. Untuk backup,
hentikan service sebentar, salin folder data, lalu jalankan kembali. Jangan hapus
folder host tersebut jika riwayat masih diperlukan.

## Quick start (local)

```bash
cargo build --release
./target/release/lansight
```

Buka `http://localhost:8080` atau dari HP di network yang sama: `http://<server-ip>:8080`.

## Login password (opsional)

Default: dashboard terbuka (tanpa login) — enak buat akses LAN lokal. Untuk wajibkan password
(mis. saat di-expose ke luar), set env var:

```bash
LANSIGHT_PASSWORD=rahasia ./target/release/lansight
```

- Tanpa `LANSIGHT_PASSWORD` (atau kosong) → auth **mati**, perilaku lama.
- Dengan password di-set → dashboard dan API perangkat minta login. Buka `/` → redirect ke `/login`, isi password,
  dapat cookie sesi (HttpOnly, SameSite=Lax) yang berlaku 30 hari. Tombol **Keluar** di header buat logout.
- Token sesi acak (bukan turunan password) dan disimpan di memory — **restart server = semua harus login ulang**.
- `LANSIGHT_COOKIE_SECURE=1` → tambah atribut `Secure` ke cookie. Set ini kalau akses **hanya** lewat
  HTTPS/tunnel (kalau di-set tapi akses via http LAN polos, browser tidak akan simpan cookie → tidak bisa login).

> ⚠️ Di LAN http polos, password login terkirim plaintext. Fitur ini lapisan tambahan — untuk expose
> ke publik tetap taruh di balik HTTPS (lihat Cloudflare Tunnel di bawah).

## Deploy ke Coolify

Target: **Docker Engine pada server Linux di LAN yang ingin dipindai**. Container
memakai `network_mode: host`, sehingga port dashboard langsung menjadi port host
dan tidak memakai mapping `ports:`. VPS di luar LAN tidak otomatis bisa memindai
Wi-Fi rumah. Scanner saat ini mendeteksi satu subnet IPv4 `/24` dari IP lokal;
server dengan VPN atau beberapa interface perlu dicek lewat log `Local IP` dan `Subnet`.

1. Push repo ini, lalu buat Application dari repository di Coolify.
2. Pilih build strategy/build pack **Docker Compose**, base directory `/`, dan
   Compose location `/docker-compose.yml`. Compose membangun image lewat `Dockerfile`.
3. Pilih **Raw (deploy file as-is)** di pengaturan Docker Compose agar konfigurasi
   host network tetap digunakan. Jangan aktifkan **Connect to predefined network**.
   Kosongkan Domains; aksesnya langsung lewat LAN atau tunnel di host.
4. Isi Environment Variables berikut sebelum deploy:

   | Variable | Nilai / fungsi |
   |---|---|
   | `PORT` | `28080`, atau port host lain yang kosong |
   | `LANSIGHT_DATA_DIR` | `/data/lansight`, atau direktori data deployment lama |
   | `LANSIGHT_PASSWORD` | Password privat untuk login; kosong berarti tanpa login |
   | `LANSIGHT_COOKIE_SECURE` | `0` untuk HTTP LAN, `1` untuk akses hanya lewat HTTPS |

   `DATA_DIR=/data` di dalam container sudah diatur oleh Compose. Pastikan direktori
   host dapat ditulis oleh container dan tidak dipakai instance LANSight lain.
5. Deploy, lalu buka `http://<server-ip>:28080` untuk akses LAN. Periksa log bahwa
   subnet sesuai LAN yang dituju dan status container menjadi **healthy**.

Image menyediakan `/healthz` yang mengembalikan `ok` tanpa login. Health check hanya
memeriksa respons HTTP aplikasi; bukan bukti bahwa pemindaian LAN atau penulisan
JSON berhasil. Periksa hasil scan dan pastikan tidak ada log `failed to save device DB`.

Build image memverifikasi `lansight --version` sebelum image selesai dibuat. Perintah
ini hanya mencetak versi, tanpa memindai jaringan atau membuka file data. Build
tidak memakai binary sementara untuk cache dependensi.

Konfigurasi ini mengikuti [Docker host networking](https://docs.docker.com/engine/network/drivers/host/)
dan [Coolify Docker Compose / Raw deployment](https://coolify.io/docs/applications/builds/docker-compose).
Docker Desktop di macOS/Windows bukan acuan untuk validasi ARP/ICMP: host networking
Desktop hanya mendukung TCP/UDP, berbeda dari Docker Engine Linux.

### Alternatif: Docker Compose langsung

Di server Linux, salin contoh konfigurasi untuk deployment baru:

```bash
cp .env.example .env
```

Edit `.env` sesuai kebutuhan, lalu jalankan:

```bash
docker compose config --quiet
docker compose up -d --build
docker compose ps
docker compose logs --tail=100 lansight
curl --fail http://127.0.0.1:28080/healthz
```

Sesuaikan port pada URL bila `PORT` diubah. `.env.example` memakai cookie HTTP (`0`)
untuk akses LAN; bila variabel itu tidak diisi, Compose tetap memakai default HTTPS (`1`).
Jangan menimpa `.env` deployment yang sudah berjalan. File `.env` dan data lokal
diabaikan Git serta dikeluarkan dari Docker build context.

### Akses dari luar rumah (Cloudflare Tunnel)

Jalankan `cloudflared` di host Linux yang sama (atau container dengan host network),
arahkan origin tunnel ke `http://127.0.0.1:28080`, dan set
`LANSIGHT_COOKIE_SECURE=1` serta `LANSIGHT_PASSWORD` sebelum memakai URL HTTPS.
Di container bridge terpisah, `localhost` menunjuk container tunnel sendiri.

⚠️ **Pakai auth sebelum expose ke publik.** Tanpa auth, siapa pun yang tahu URL bisa
melihat perangkat di jaringan Anda. Karena aplikasi bind ke semua interface host,
batasi akses langsung ke port 28080 lewat firewall bila akses ditujukan hanya melalui tunnel.

## Catatan tentang MAC address

- **Linux server (akses host network)**: ARP table accessible → MAC lengkap untuk semua device aktif.
- **Android tanpa root**: SELinux block `/proc/net/arp`. MAC hanya didapat dari SSDP UUID (router, smart TV, printer) atau NBSTAT (PC Windows). Phone Android/iOS biasanya kosong (mereka pakai randomized MAC + jarang broadcast UPnP).

## Troubleshooting

| Gejala | Sebab | Solusi |
|---|---|---|
| Tidak ada device terdeteksi | Network/subnet tidak sesuai | Gunakan Raw Compose dengan host network; cek `Local IP` dan `Subnet` di log |
| MAC selalu kosong | Tidak akses ke ARP cache | Pastikan host network mode aktif |
| Login berulang saat akses HTTP | Cookie `Secure` aktif | Set `LANSIGHT_COOKIE_SECURE=0` untuk HTTP LAN |
| Riwayat hilang setelah redeploy | Mount data berubah / tidak persisten | Pakai direktori host yang sama pada `LANSIGHT_DATA_DIR` |
| Container gagal bind | Port host sudah dipakai | Set `PORT` ke port kosong; host network tidak memakai port mapping |
| Vendor `Randomized MAC` | MAC privacy aktif di device (normal di iOS/Android modern) | Tidak ada — disengaja oleh OS device |
| Scan stuck di "scanning" | Network bermasalah / firewall block | Cek server bisa ping ke device LAN |

## Stack

Rust · Axum · Tokio · Vanilla HTML/CSS/JS (no framework di frontend)

## License

MIT
