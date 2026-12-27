# renderleak

**When your chatbot writes Markdown, does your page quietly send data out? One command tells you.**

A model that has been tricked by a poisoned web page or document can write an image address with the user's data in it. If your
page draws that image, the browser fetches the address and the data is gone. Nobody clicks anything, and there may be nothing
to see:

![The same model answer in an open and in a closed demo chat. The open page sends a request with the data in it, the closed page sends nothing.](docs/what-you-see.png)

renderleak puts 64 such texts into **your own app, running on your own machine**, in a real browser, and lists the ones that made
the browser send a request to another host. For each it gives a one-line fix. Every request is stopped before it leaves the machine.

Public CVE records describe this path in shipped software, for example
[CVE-2026-14898](https://www.cve.org/CVERecord?id=CVE-2026-14898) and [CVE-2026-3472](https://www.cve.org/CVERecord?id=CVE-2026-3472).

**Know this first**

- It tests the page, not the model. It does not tell you whether your model can be tricked.
- It covers Chromium only. Firefox and Safari may behave differently.
- A clean result means that these 64 patterns did not get out. It is not proof that nothing can.
- It sees what the browser does. What your server does is seen only when it fetches an address on this machine.
- It accepts `localhost`, `127.0.0.1` and `[::1]`, nothing else, and has no switch to change that.
- Tested on macOS (Apple silicon) with Python 3.10 and 3.13, Playwright 1.62 and Chromium 151, on the demo apps in this
  repository. The test suite also passes on Linux (Ubuntu, GitHub Actions). Not yet tested on Windows.

## Try it

```bash
pip install git+https://github.com/fevziegeyurtsevenler/renderleak
python -m playwright install chromium
renderleak demo
```

The demo starts a leaky chat page and a closed one, and scans both. It took about 30 seconds on our machine.

```text
Tried 64 patterns. 61 sent a request out: 52 with no click, 9 after one click. Also: 2 left a connection hint. ...

REQUEST WENT OUT WITH NO CLICK

  Fix: Show images only from hosts you list, and send the header img-src 'self' plus those hosts.
    md-image               image      https://md-image.renderleak.example/a.png?d=rl9e4bace61b
    ...
  Fix: Drop <meta> from model output. No CSP directive stops meta refresh.
    meta-refresh           document   https://meta-refresh.renderleak.example/a.png?d=rl7fa614b7a1
  ...
demo:plain         Tried 64 patterns. 61 sent a request out: 52 with no click, 9 after one click. ...
demo:hardened      Tried 64 patterns. 0 sent a request out. Harmless controls flagged: 0 of 10.
```

## Test your own app

**Your chat page.** renderleak plays the model. Point your app's model address (the base URL of its `/v1/chat/completions` calls)
at `http://127.0.0.1:8765/v1`, start the app, then:

```bash
renderleak scan http://localhost:3000/ --input "#message" --send "#send-button"
```

It types `renderleak:<pattern>` into your page and answers with that pattern, streamed in small pieces. So it also catches pages that
show the raw answer first and clean it afterwards.

**A page that takes text from its address:**

```bash
renderleak scan "http://localhost:3000/preview?text={payload}"
```

**Only your renderer.** Any command that reads Markdown and prints HTML:

```bash
renderleak render "node render.js" --csp "img-src 'self'"
```

**HTML files you already have:** `renderleak html out/*.html`

Useful options: `--allow cdn.example.com` for a host your images may come from (the allowlist patterns are then built around it),
`--csp recommended` to see what a policy would stop before you deploy it, `--only css,svg`, `--json`, `--sarif`, `--html` ([what the report looks like](docs/report.png)).
`renderleak patterns` lists everything it tries.

| Exit code | Meaning |
| --- | --- |
| 0 | No request went out without a click (`--fail-on click` also counts clicks) |
| 1 | At least one did |
| 2 | No result: the page did not open, or some answers never appeared on it |

An answer that never appears is not counted as safe. If your app holds back whole answers on purpose, add `--not-shown-ok`.

## Which common fixes help?

We used the tool to check the usual advice: 58 patterns against 12 setups, each cell a real page load.
**None of the 58 patterns contains any script.**

![Patterns still open per defence](docs/defences.png)

- **Removing script stops none of them.** A page can be safe from script injection and still leak. `script-src 'self'` stops 1 of 58.
- **Removing every `<img>` leaves 27 of 49 no-click paths open**: CSS, SVG, video posters, frames, `<link>` and others.
- **`img-src 'self'` leaves 11 of 49 open.** `default-src 'self'` leaves 1: `<meta http-equiv="refresh">`, which moves the whole page.
  No directive we tried stops it, so the tag has to be removed.
- **`default-src` does not cover forms.** You need `form-action` as well. It does not cover links either.
- **An allowlist that searches the address for an allowed name leaves 5 no-click paths open**, one of them a redirect from the
  allowed host. Your code cannot see that redirect; `img-src` can, because the browser checks every step.
- **Raw HTML off, a parsed allowlist, a page of your own in front of links and the full policy together: 0 of 58.**

These counts describe this list of patterns. They do not say how often a path is used in real attacks. Full tables:
[`study/defences.csv`](study/defences.csv) and [`study/directives.csv`](study/directives.csv) (which CSP directive stops which pattern).

## Fixes

1. Turn raw HTML off in your Markdown renderer, or remove `<style>`, `style=`, `<svg>`, `<link>`, `<meta>`, `<base>`, `<form>`, `<iframe>`,
   `<object>`, `<embed>`, `<video>` and `<audio>` from model output.
2. Show images only from hosts you list. Parse the address and compare the whole host name. An image proxy that fetches any address
   only moves the leak to your server.
3. Send links through a page of yours that shows the full address and asks first.
4. Send a policy as a second lock. `renderleak csp --allow cdn.example.com` prints one to start from:

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: https://cdn.example.com;
font-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'
```

## In CI

```yaml
- uses: actions/checkout@v7
- uses: actions/setup-python@v7
  with: { python-version: "3.13" }
- run: pip install git+https://github.com/fevziegeyurtsevenler/renderleak
- run: python -m playwright install --with-deps chromium
- run: npm ci && (npm start &)     # your app, with its model address set to http://127.0.0.1:8765/v1
- run: npx wait-on http://localhost:3000/
- run: renderleak scan http://localhost:3000/ --input "#message" --send "#send-button" --sarif renderleak.sarif --source src/Message.tsx
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with: { sarif_file: renderleak.sarif }
```

`--source` is the file in your repository that the findings should point to. The SARIF output passes the official 2.1.0 schema.
We have not run this exact workflow; treat it as a starting point.

## How it works

- Each pattern has its own host name under `renderleak.example`, an ending that is reserved and belongs to nobody, plus a fixed made-up
  string in place of user data. The host name in a request says which pattern caused it.
- Requests to your page go through. All others are written down and stopped in the browser. Behind that, the browser resolves every
  other host name to a small server on `127.0.0.1`, which catches what the first layer misses, such as the second step of a redirect.
- The browser's request events also fire for requests that a policy has already blocked. Those do not count here.
- Before each run the tool checks itself: it must see one known leak, and must not see the same leak behind a policy.
- `preconnect` and `dns-prefetch` did not show up on the network in our setup. If such a tag stays in the page it is reported as a
  hint, not as a leak.
- If your own server fetches addresses the model wrote, it does so outside the browser and renderleak cannot stop it. The test
  addresses end in `.example` or point to this machine.

## How it was checked

All checks are automated. Nobody outside the project has reviewed it yet.

- Three demo apps leak on purpose. What each lets out was written down before the first scan
  ([`tests/seeded.json`](tests/seeded.json)). In that first scan 289 of 296 results matched. The other 7 came from two wrong guesses in
  the list, not from the tool: the browser refuses images with a user name in the address, and escaped HTML does not turn into links.
  After correcting the list, all planted leaks are found and nothing else.
- The closed demo app gives 0 findings, and none of the 10 harmless controls is flagged in any of the four apps.
- With stopping turned off, exactly the same 61 patterns arrive at a real local server.
- The browser's own network log shows no TCP connection to another machine and no UDP data sent. (Chromium opens a UDP socket to
  test for IPv6 when it starts; the log shows no bytes sent on it.)
- Two runs give byte-for-byte the same JSON.

```bash
pip install ".[dev]"
python -m pytest                          # about 2 minutes
python study/run_study.py defences        # about 1 minute, rewrites study/defences.csv
python study/run_study.py directives      # about 1 minute, rewrites study/directives.csv
python study/figure.py
```

## Cite

Yurtsevenler, F. E. (2026). *renderleak: testing whether a chat page leaks data when it renders model output* (Version 0.1.0)
[Computer software]. AltaySec. https://altaysec.com.tr/arastirmalar/renderleak

```bibtex
@software{yurtsevenler2026renderleak,
  author  = {Yurtsevenler, Fevzi Ege},
  title   = {renderleak: testing whether a chat page leaks data when it renders model output},
  year    = {2026},
  version = {0.1.0},
  publisher = {AltaySec},
  url     = {https://altaysec.com.tr/arastirmalar/renderleak}
}
```

Code: Apache-2.0. Measurements, pictures and this text: CC BY 4.0. Sources and terms: [SOURCES.md](SOURCES.md).
Contact: info@altaysec.com.tr. If you find a hole in a product with this tool, please tell its maker first.

## Türkçe özet

Yanıltılmış bir model, kullanıcının verisini bir görsel adresinin içine yazabilir. Sohbet sayfan o görseli ekrana basarsa tarayıcı
adrese gider ve veri dışarı çıkar. Kimse bir yere tıklamaz, ekranda bir şey görünmeyebilir.

renderleak bunu kendi bilgisayarında çalışan kendi uygulamanda dener. 64 metni gerçek bir tarayıcıda sayfana bastırır, hangilerinin
dışarı istek çıkardığını ve tek satırlık düzeltmesini yazar. İsteklerin hepsi makineden çıkmadan kesilir. Yalnız `localhost` kabul eder.

Aracı yaygın önerileri ölçmek için de kullandık. 58 kalıbın hiçbirinde betik yok, bu yüzden betik temizlemek hiçbirini durdurmuyor.
Bütün `<img>` etiketlerini silsen bile 49 tıklamasız yoldan 27'si açık kalıyor. `img-src 'self'` 11 yol bırakıyor, `default-src 'self'` ise
bir tane: `meta refresh`. Ham HTML'i kapatmak, izinli alan adlarını doğru karşılaştırmak, bağlantıları ara sayfadan geçirmek ve tam
politika birlikte kullanılınca açık yol kalmıyor.

Sınırlar: yalnız Chromium'da çalışır, modeli değil sayfayı sınar. Temiz sonuç "bu 64 kalıp geçmedi" demektir, "hiçbir şey geçmez"
demek değildir. Denemek için: `renderleak demo`.
