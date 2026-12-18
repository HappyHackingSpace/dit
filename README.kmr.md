# dît
![Banner](banner.png)

[English](README.md) · Kurmancî


**dît** (bi Kurdî tê wateya *hate dîtin*) bi fêrbûna makîneyê cureyê rûpeleke HTML, form û qadên wê ji te re dibêje.

Ew rûpelan dabeş dike (têketin, xeletî, landing, blog, hwd.), nas dike ka form têketin, lêgerîn, tomarkirin, vegerandina şîfreyê, têkilî, lîsteya emailê, forma fermanê an tiştekî din e, û her qadê dabeş dike (navê bikarhêner, şîfre, email, query a lêgerînê, hwd.). Tu girêdayiyeke ML a derveyî nîne.

## Sazkirin

```bash
go install github.com/happyhackingspace/dit/cmd/dit@latest
```

## Bikaranîn

### Wekî pirtûkxane

```go
import "github.com/happyhackingspace/dit"

// Load classifier. On first call, if no model.json is found in the current
// directory (walked up to the nearest go.mod) or in ~/.dit/, the pretrained
// model is downloaded from Hugging Face to ~/.dit/model.json (~93MB, one-time)
// and reused on subsequent calls.
c, _ := dit.New()

// Or load an explicit file (no network, no search).
c, _ := dit.Load("path/to/model.json")

// Classify page type
page, _ := c.ExtractPageType(htmlString)
fmt.Println(page.Type)  // "login"
fmt.Println(page.Forms) // form classifications included

// Classify forms in HTML
results, _ := c.ExtractForms(htmlString)
for _, r := range results {
    fmt.Println(r.Type)   // "login"
    fmt.Println(r.Fields) // {"username": "username or email", "password": "password"}
}

// With probabilities
pageProba, _ := c.ExtractPageTypeProba(htmlString, 0.05)
formProba, _ := c.ExtractFormsProba(htmlString, 0.05)

// Train a new model
c, _ := dit.Train("data/", &dit.TrainConfig{Verbose: true})
c.Save("model.json")

// Evaluate via cross-validation
result, _ := dit.Evaluate("data/", &dit.EvalConfig{Folds: 10})
fmt.Printf("Form accuracy: %.1f%%\n", result.FormAccuracy*100)
fmt.Printf("Page accuracy: %.1f%%\n", result.PageAccuracy*100)
```

### Wekî CLI

```bash
# Classify page type and forms on a URL
dit run https://github.com/login

# Classify forms in a local file
dit run login.html

# With probabilities
dit run https://github.com/login --proba

# Download training data and model from Hugging Face
dit data download

# Train a model
dit train model.json --data-folder data

# Evaluate model accuracy
dit evaluate --data-folder data

# Upload training data and model to Hugging Face
dit data upload
```

## Cureyên rûpelan

| Cure | Danasîn |
|------|-------------|
| `login` | Rûpela têketinê |
| `registration` | Rûpela tomarkirinê / signup |
| `search` | Rûpela encamên lêgerînê |
| `checkout` | Rûpela checkout / dayînê |
| `contact` | Rûpela têkiliyê |
| `password_reset` | Rûpela nûkirina şîfreyê |
| `landing` | Rûpela landing / sereke |
| `product` | Rûpela berhemê |
| `blog` | Rûpela blog / gotarê |
| `settings` | Rûpela mîhengan / hesabê |
| `soft_404` | Soft 404 (HTTP 200 lê naveroka "nehat dîtin") |
| `error` | Rûpela xeletiyê (404, 403, 500, hwd.) |
| `captcha` | Rûpela CAPTCHA / naskirina botan |
| `parked` | Rûpela parkkirina domainê |
| `coming_soon` | Rûpela di bin avakirinê / lênêrînê de |
| `admin` | Panela rêveberiyê / dashboard |
| `directory_listing` | Indexa peldanka vekirî |
| `default_page` | Rûpela pêşdanasînê ya serverekî nemîhengkirî |
| `waf_block` | Rûpela astengkirina WAF |
| `other` | Cureyekî din ê rûpelê |

## Cureyên forman

| Cure | Danasîn |
|------|-------------|
| `login` | Forma têketinê |
| `search` | Forma lêgerînê |
| `registration` | Forma tomarkirinê / signup |
| `password/login recovery` | Forma nûkirin / vegerandina şîfreyê |
| `contact/comment` | Forma têkilî an şîroveyê |
| `join mailing list` | Tomarbûna newsletter / lîsteya emailê |
| `order/add to cart` | Forma fermanê an zêdekirina li sepetê |
| `other` | Cureyekî din ê formê |

## Cureyên qadan

| Kategorî | Cure |
|----------|-------|
| **Rastkirin** | username, password, password confirmation, email, email confirmation, username or email |
| **Nav** | first name, last name, middle name, full name, organization name, gender |
| **Navnîşan** | country, city, state, address, postal code |
| **Têkilî** | phone, fax, url |
| **Lêgerîn** | search query, search category |
| **Naverok** | comment text, comment title, about me text |
| **Bişkok** | submit button, cancel button, reset button |
| **Piştrastkirin** | captcha, honeypot, TOS confirmation, remember me checkbox, receive emails confirmation |
| **Ewlehî** | security question, security answer |
| **Dem** | full date, day, month, year, timezone |
| **Berhem** | product quantity, sorting option, style select |
| **Yên din** | other number, other read-only, other |

Lîsteya tevahî ya 79 kodên cureyên qadan di `data/config.json` de ye (ji bo wergirtina daneyan `dit data download` bixebitîne).

## Rastbûn

Encamên cross-validation (10-fold, li gorî domainê komkirî):

| Pîvan | Puan |
|--------|-------|
| Rastbûna cureyê formê | 82.9% (1135/1369) |
| Rastbûna cureyê qadê | 86.6% (4518/5218) |
| Rastbûna rêzê | 78.7% (1025/1302) |
| Rastbûna cureyê rûpelê | 53.4% (403/754) |
| F1 a macro ya rûpelê | 40.2% |
| F1 a weighted ya rûpelê | 53.6% |

Li ser 1000+ formên webê yên nîşankirî û 754 rûpelên webê yên nîşankirî hatiye perwerdekirin.

## Kî bi kar tîne

- [katana](https://github.com/projectdiscovery/katana): Frameworkeke crawling û spidering a nifşê nû
- [httpx](https://github.com/projectdiscovery/httpx): Amûrgeheke HTTP ya bilez û pirarmanc

## Beşdarî

Li [CONTRIBUTING.md](CONTRIBUTING.md) binêre.

## Spas

Veguhastina Go ya [Formasaurus](https://github.com/scrapinghub/Formasaurus).

## Lîsans

[MIT](LICENSE)
