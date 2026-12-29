# Mihenk

Biten bir programı ikinci kez, yapıldığından farklı bir yoldan kontrol eden ve güvenlik testinden geçiren araç. Adını altının ayarını gösteren mihenk taşından alır.

Üç katmanı vardır:

1. **Makine.** `mihenk` programı sekiz kontrolü çalıştırır.
2. **Yabancı gözüyle kullanım.** `second-look` skill'i Claude'a bitmiş programı gerçekten kullandırır. Oyunlar ve pencereli programlar için [Seyir](https://github.com/Can-5/seyir) kullanılır.
3. **Taze göz.** `denetci` ajanı, programı yapan konuşmayı görmeden onu bozmaya çalışır.

Claude Code eklentisi olarak kurulunca, yeni yapılan ya da en az beş kaynak dosyası değişen projelerde Claude bitirmeden önce bu kontrol kendiliğinden bir kez istenir.

## Kurulum

Gerekenler: Linux (x86-64), `bubblewrap`. Varsa kullanılır: `gitleaks`, `semgrep`, `cargo`, `npm` ya da `pnpm`, `godot`.

```sh
tar xf mihenk-0.1.0-linux-x86_64.tar.gz && mihenk-0.1.0-linux-x86_64/install.sh
claude plugin marketplace add Can-5/mihenk
claude plugin install mihenk@mihenk
```

Kaynaktan: `tools/package.sh --install`.

## Kullanım

```sh
mihenk check proje/                  # bütün kontroller
mihenk check proje/ --only secrets   # tek kontrol
mihenk web http://localhost:3000     # çalışan web programına saldırı denemesi
```

| Kontrol | Ne arar |
| --- | --- |
| `fresh` | Temiz bir kopyayı ağ olmadan derler ve test eder: unutulmuş dosyalar, bu bilgisayara bağlı yollar, bazen geçen testler |
| `secrets` | Dosyalarda ve git geçmişinde sırlar, kullanıcı adını ele veren yollar |
| `dependencies` | Kullanılan sürümlerin bilinen açıkları |
| `code` | Kaynaktaki riskli kalıplar |
| `semgrep` | Semgrep'in kendi kuralları |
| `tauri` | Tauri penceresinin fazla yetkileri |
| `binary` | Derlenmiş programın korumaları ve derleyenin izleri |
| `hostile` | Komut satırı programlarına beklenmedik girdiler |
| `web` | XSS, SQL enjeksiyonu, dosya sızması, açık yönlendirme, CORS, çerezler, başlıklar |

## Bilmen gerekenler

- Temiz rapor "güvenli" demek değildir; yalnızca adı geçen şeylerin arandığını söyler. Çalışmayan kontrol raporda ayrıca yazar.
- `web` yalnızca bu bilgisayarda çalışan adreslere gider ve yalnızca GET gönderir. POST ile gönderilen formları denemez.
- `dependencies` herkese açık paketlerin adını ve sürümünü osv.dev'e gönderir. `semgrep` kurallarını semgrep.dev'den alır. Kaynak kodu hiçbir yere gitmez.
- Denenen program bubblewrap içinde, ağ ve ev klasörü olmadan çalışır.
- Kendi kayıtları `~/.local/state/mihenk` içindedir.

MIT lisansı.
