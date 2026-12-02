# Brand Guide

# Horizon Labs — Brand Guide

**Markenleitfaden · v1.0 · August 2026**

Alles, was die Website ausmacht — und alles, was darauf aufbaut: Logo, Farbe,
Typografie, Layout, Komponenten, Bewegung und Sprache, in verbindlichen Werten.

* Domain / Kurzform: **hlabs.biz**
* Kontakt: **[hello@hlabs.biz](mailto:hello@hlabs.biz)**
* Sprache: **Deutsch, „Du“**
* Umsetzung: statische One-Page-Website, keine Abhängigkeiten außer Google Fonts
* Interaktive Fassung: `brand-guide.html` · Artifact: https://claude.ai/code/artifact/9250ce08-3590-40e7-8ba1-912fb9622726

***

## 01 — Marke

Horizon Labs ist ein Software-Studio. Der Auftritt macht aus der Bandbreite eine
einzige klare Aussage und lässt das Bild die Arbeit tun.

### Name & Schreibweise

* **Horizon Labs** — im Fließtext immer beide Wörter, großgeschrieben, mit Leerzeichen.
* In der Wortmarke gesetzt als **HORIZON LABS** (Versalien, zweizeilig).
* Domain / Kurzform: **hlabs.biz** — klein, ohne `www`.
* Kontakt: **[hello@hlabs.biz](mailto:hello@hlabs.biz)**.

### Positionierung

Ein Ansprechpartner für Softwareentwicklung, Web Design und App Entwicklung —
alles aus einer Hand. Die Website ist ein One-Pager: eine Seite, wenig Text,
der Padel Counter als eigener Abschnitt.

### Verbindlicher Standardsatz (Wortlaut — nicht umformulieren)

> Horizon Labs ist für alle Anforderungen im Bereich **Softwareentwicklung**,
> **Web Design** und **App Entwicklung** dein richtiger Ansprechpartner.

Die drei fett gesetzten Begriffe tragen auf der Website den `<mark>`-Unterstrich (Coral).

### Claim

„**Wir bauen, was als Nächstes kommt.**“
Unterzeile: *Software, Web und Apps — aus einer Hand.*

### Markenpersönlichkeit

| Attribut              | Bedeutung                                                     |
| --------------------- | ------------------------------------------------------------- |
| **Ruhig**             | Viel Weißraum, wenig Text, gedämpfte Bewegung. Nichts drängt. |
| **Präzise**           | Feste Werte, klare Kanten, saubere Typo. Laborhafte Sorgfalt. |
| **Direkt**            | „Du“, kurze Sätze, ein Gedanke pro Abschnitt.                 |
| **Zukunftszugewandt** | „Horizon“ — der Blick nach vorn, ohne Techno-Pathos.          |

***

## 02 — Logo

Ein Erlenmeyerkolben mit aufsteigenden Blasen, daneben die Wortmarke.
Kanonische Datei: `assets/img/logo-lockup.png` (freigestellt, Tinte, 704 × 407).

### Aufbau der Bild-Wortmarke

* **Kolben** — flache Lippe, langer Hals, dreieckiger Korpus mit breitem Standfuß.
  Als gleichmäßige Kontur gezeichnet (Strichstärke 13 bei viewBox `0 0 200 272`),
  Flüssigkeit als Vollfläche, drei kleine Negativ-Blasen darin, aufsteigende
  Blasen darüber (gefüllt + Ring).
* **Wortmarke** — HORIZON / LABS, zweizeilig, Montserrat 800, Versalien.
* **Domain** — hlabs.biz, direkt unter der Wortmarke, Montserrat 600.

### Der animierte Kolben

Im Hero steht der Kolben zusätzlich groß und für sich — mit dauerhaft schwebender
Bewegung und aufsteigenden Blasen (siehe *07 Bewegung*). Er trägt `currentColor`
und nimmt die Farbe des Kontexts an: Tinte auf Hell, Weiß auf Dunkel und Teal.

### Platzierung

* Immer **oben links**, in der fixierten Kopfzeile (`--nav-h: 56px`).
* Bildhöhe 44 px (mobil 36 px). Verlinkt auf den Seitenanfang.

### Freiraum & Mindestgröße

* Schutzraum ringsum: mindestens die Höhe der Wortmarken-Zeile „LABS“.
* Mindesthöhe der Bild-Wortmarke: 28 px digital. Darunter nur die Kolben-Marke allein.

### Farbvarianten

| Variante                                                                    | Anwendung              |
| --------------------------------------------------------------------------- | ---------------------- |
| **Tinte auf Hell** — `#16211f` / reines Schwarz auf `--bg` / `--bg-soft`    | Standard               |
| **Weiß auf Dunkel / Teal** — `#ffffff` / `#eef4f2` auf `--dark-2` oder Teal | Hero, App-Icon, Footer |

### Dateien

| Datei                        | Zweck                                                  |
| ---------------------------- | ------------------------------------------------------ |
| `assets/img/logo-lockup.png` | Bild-Wortmarke, freigestellt (Tinte). Nav & allgemein. |
| `hlabs-logo.jpeg`            | Original-Lockup auf Papier. Quelle / Print.            |
| `assets/img/logo.svg`        | Vektor-Nachbau der Kolben-Marke. Reserve / Skalierung. |
| `favicon.svg`                | Kolben hell auf dunklem Rechteck (`rx 46`).            |

### Erlaubt

* Auf ruhigem, kontrastreichem Grund platzieren.
* Einfarbig halten: Tinte oder Weiß.
* Proportional skalieren, Schutzraum wahren.

### Nicht

* Verzerren, drehen, Blasen entfernen oder umfärben.
* Auf unruhige Fotos ohne Abdunklung legen.
* Effekte: Schlagschatten, Kontur, Verlauf im Logo.
* Wortmarke neu setzen (andere Schrift, gesperrt, kursiv).

***

## 03 — Farbe

Warmes Papier als Grund, tiefes Teal-Grün als Marke, Coral nur als seltener
Akzent. Alle Werte sind CSS-Custom-Properties in `:root`.

### Marken- & Flächenfarben

| Name           | Hex                  | Token          | Rolle                                           |
| -------------- | -------------------- | -------------- | ----------------------------------------------- |
| Papierweiß     | `#FBFAF8`            | `--bg`         | Heller Grund der Seite                          |
| Sandpanel      | `#EFECE6`            | `--bg-soft`    | Abgesetzte helle Flächen: Kontakt, Karten-Grund |
| Teal-Tinte     | `#16211F`            | `--ink`        | Fließtext & Überschriften auf Hell              |
| Tinte gedämpft | `#596763`            | `--ink-soft`   | Sekundärtext, Footer                            |
| Teal           | `#12A594`            | `--brand`      | Aktion: Buttons, CTA, aktive Zustände           |
| Teal dunkel    | `#0B7D70`            | `--brand-deep` | Button-Hover, Links, Kicker auf Hell            |
| Teal hell      | `#34D8C4`            | `--brand-lite` | Akzent auf Dunkel: Kicker, Kartennummer, Badge  |
| Coral          | `#FF6A4D`            | `--coral`      | Sehr sparsam: `<mark>`-Unterstrich, Padel-Ball  |
| Dunkel 1       | `#0B1C19`            | `--dark-1`     | Verlaufsstop dunkler Sektionen                  |
| Dunkel 2       | `#05100E`            | `--dark-2`     | Tiefster Grund: Hero, Padel, `theme-color`      |
| Linie          | `rgba(22,33,31,.14)` | `--line`       | Trenner, Rahmen, Grid-Fugen                     |

### Text auf dunklen Flächen

| Wert                    | Verwendung                                    |
| ----------------------- | --------------------------------------------- |
| `#EEF4F2`               | Primärtext auf Dunkel (Hero, Padel, App-Icon) |
| `#9FB8B2`               | Hero-Unterzeile, gedämpft                     |
| `#B6C9C4`               | Padel-Fließtext                               |
| `rgba(255,255,255,.80)` | Karten-Fließtext über Foto                    |

### Verläufe

```css
/* Hero */
radial-gradient(135% 105% at 50% -12%, #12463f 0%, #0a221e 46%, #05100e 100%);

/* Padel-Sektion */
linear-gradient(170deg, #05100e 0%, #08231f 100%);

/* Foto-Abdunklung (Karten), von unten */
linear-gradient(to top, rgba(6,16,14,.82) 0%, rgba(6,16,14,.15) 55%, rgba(6,16,14,.35) 100%);

/* App-Icon-Kachel */
linear-gradient(150deg, #1cc3ad 0%, #0a6f64 100%);
```

### Regeln

* Teal ist die einzige Aktionsfarbe. Kein zweiter „Button-Ton“.
* Coral erscheint pro Ansicht höchstens ein- bis zweimal.
* Große Flächen sind entweder warmes Papier *oder* tiefes Dunkelgrün — kein reines
  Grau, kein reines Schwarz.

***

## 04 — Typografie

Zwei Schriften: **Montserrat** trägt Wortmarke, Überschriften, Labels und Buttons;
**Inter** den Fließtext. Beide über Google Fonts.

### Schriften & Schnitte

| Rolle            | Schrift / Schnitte                                                  |
| ---------------- | ------------------------------------------------------------------- |
| Display          | Montserrat — 600, 700, 800                                          |
| Fließtext        | Inter — 400, 500, 600                                               |
| Fallback Display | `"Montserrat", "Futura", system-ui, sans-serif`                     |
| Fallback Text    | `"Inter", system-ui, -apple-system, BlinkMacSystemFont, sans-serif` |

Einbindung:

```
https://fonts.googleapis.com/css2?family=Montserrat:wght@600;700;800&family=Inter:wght@400;500;600&display=swap
```

### Type-Skala

| Rolle            | Schrift / Gewicht | Größe                                   | Laufweite / Zeilenhöhe          |
| ---------------- | ----------------- | --------------------------------------- | ------------------------------- |
| **H1 / Hero**    | Montserrat 800    | `clamp(2.15rem, 5.8vw, 4.1rem)`         | −0.015em · 1.07                 |
| **H2 / Sektion** | Montserrat 800    | `clamp(2.1rem … 2.7–3.8rem)` je Sektion | −0.015em · 1.07                 |
| **Statement**    | Montserrat 700    | `clamp(1.5rem, 4vw, 2.8rem)`            | −0.015em · 1.24 · max 22ch      |
| **Lead / Padel** | Inter 400         | `clamp(1.05rem, 2.2vw, 1.35rem)`        | 1.55                            |
| **Body**         | Inter 400         | `1rem`                                  | 1.55                            |
| **Kicker**       | Montserrat 700    | `12px`                                  | .16em · uppercase · Prefix „— “ |
| **Kartennummer** | Montserrat 700    | `14px`                                  | .2em · `--brand-lite`           |
| **Button**       | Montserrat 700    | `15px`                                  | .02em · uppercase               |
| **Badge**        | Montserrat 600    | `12px`                                  | .08em · uppercase               |
| **Scroll-Label** | Montserrat        | `10px`                                  | .22em · uppercase               |

### Regeln

* Überschriften: negative Laufweite (−0.015em), kurze Zeilen, ausbalancierter Umbruch.
* Versalien immer mit positiver Laufweite: Nav .1em · Kicker/Nummer .16–.2em · Button .02em · Badge .08em.
* Fließtext: Zeilenhöhe 1.55, Zeilenlänge \~65 Zeichen, kein Blocksatz.
* Das große Statement bricht bewusst früh um (max. \~22 Zeichen pro Zeile).
* Montserrat nur in den geladenen Schnitten 600/700/800 — keine künstlichen Zwischengewichte.

***

## 05 — Layout & Raster

Eine Spalte, breite Ränder, großzügiger vertikaler Rhythmus. Jede Sektion trägt
genau eine Aussage.

### Maße

| Token / Größe | Wert & Bedeutung                                                              |
| ------------- | ----------------------------------------------------------------------------- |
| `--maxw`      | `1180px` — Inhaltsbreite (Statement, Padel-Text, Footer)                      |
| `--pad`       | `clamp(22px, 6vw, 88px)` — seitlicher Rand aller Sektionen                    |
| `--nav-h`     | `56px` — Höhe der fixen Kopfzeile, auch `scroll-margin-top` der Anker         |
| vertikal      | Sektions-Polster 19vh (Statement, Padel) bis 22–24vh (Kontakt); Hero `100svh` |
| Fugen         | Karten-Grid `3px`, Service-Hintergrund = `--line`                             |

### Ausrichtung

* **Zentriert:** Hero, Kontakt — die „Anfassen“-Momente.
* **Linksbündig:** Statement, Padel Counter — die Lese-Momente.

### Bruchpunkte

| Breite  | Verhalten                                                                  |
| ------- | -------------------------------------------------------------------------- |
| ≥ 900px | Leistungskarten 1 → 3 Spalten; Padel zweispaltig (`1.15fr / .85fr`)        |
| ≤ 600px | Nav-Links ausgeblendet außer CTA; Media-Bänder 66vh → 50vh; Logo 44 → 36px |

### Sektionsfolge

1. Hero — Kolben, Claim, CTA
2. Statement — der verbindliche Satz
3. Foto-Band (Parallax)
4. Leistungen — 01 / 02 / 03
5. Foto-Band (Parallax)
6. Padel Counter — Text + App-Icon, Badge „Bald verfügbar“
7. Kontakt — „Lass uns reden.“ + CTA + Mail
8. Footer

***

## 06 — Komponenten

Kleiner Baukasten, exakt wie auf der Seite.

### Navigation

* `position: fixed` · `height: 56px` · `background: rgba(251,250,248,.82)` + `backdrop-filter: blur(12px)`
* `border-bottom: 1px solid var(--line)` (verstärkt sich beim ersten Scrollen, ab `scrollY > 8`, über .3s)
* Links: Montserrat 600 · 12px · .1em · uppercase · `opacity .7 → 1`, Hover-Farbe `--brand-deep`
* CTA: `background: var(--brand)` · `border-radius: 9px` · `padding: 8px 15px`
* Logo links (`logo-lockup.png`, Höhe 44/36px), Links rechts

### Primärbutton (`.btn.btn--brand`)

* `background: var(--brand)` · Hover `var(--brand-deep)`
* `border-radius: 11px` · `padding: 15px 28px`
* Montserrat 700 · 15px · .02em · uppercase
* `box-shadow: 0 10px 30px -10px rgba(18,165,148,.6)` · `:active` → `translateY(1px)`

### Kicker-Label (`.kicker`)

* Hell: `--brand-deep` · auf Dunkel `.kicker--light`: `--brand-lite`
* Montserrat 700 · 12px · .16em · uppercase · Prefix „— “ (`opacity .6`)

### Hervorhebung (`<mark>`)

* Kein Hintergrund, Farbe geerbt
* `text-decoration: underline` · Farbe `--coral` · `2px` · `text-underline-offset: 5px`
* Nur im verbindlichen Standardsatz

### Leistungskarte (`.card`)

* Vollflächiges Foto · `::after`-Abdunkelung (`rgba(6,16,14, …)`)
* Text unten links · Nummer `--brand-lite` 14px .2em
* `min-height: 58vh` (≥900px: `74vh`)
* Hover: Foto `scale(1.06) → scale(1.12)` über `1.1s`

### Foto-Band (`.band`)

* `height: 66vh` (mobil `50vh`)
* Bild `132%` hoch, `-16%` Versatz; Parallax-Verschiebung bis ±60px

### Badge „Bald verfügbar“ (`.badge`)

* `border: 1px solid rgba(52,216,196,.45)` · Text `--brand-lite`
* `border-radius: 999px` · Montserrat 600 · 12px · .08em · uppercase
* Punkt pulst: `@keyframes ping` — `box-shadow 0 → 12px`, `2s ease-out infinite`

### App-Icon-Kachel (`.appicon`)

* `border-radius: 26%` · Verlauf `#1CC3AD → #0A6F64`
* weißer Kolben (48% Höhe) · Coral-„Ball“ unten rechts (16%, `radial-gradient(circle at 32% 30%, #ffd9cf, #ff6a4d 70%)`)
* schwebt (`flaskFloat` 8s) · ersetzt bewusst jeden App-Screenshot
* `box-shadow: 0 40px 90px -20px rgba(0,0,0,.6), inset 0 2px 3px rgba(255,255,255,.25), inset 0 -20px 40px rgba(0,0,0,.2)`

### Footer (`.foot`)

* `border-top: 1px solid var(--line)` · `padding: 26px var(--pad)`
* 12px · `--ink-soft` · Links Hover → `--ink`
* Inhalt: „© 2026 Horizon Labs“ · „[hello@hlabs.biz](mailto:hello@hlabs.biz)“

***

## 07 — Bewegung

Bewegung ist ruhig und zweckgebunden: sie führt den Blick oder hält das Logo
lebendig — sie unterhält nicht. Alles hört auf `prefers-reduced-motion`.

### `flaskFloat` — das Schweben

* Ziel: `.flask__inner` (7s) · `.appicon` (8s)
* Keyframe: `0/100% translateY(0)` · `50% translateY(-11px)`
* `ease-in-out` · `infinite`

### `bubbleRise` — die Blasen

* Ziel: `.bubble` (8 Stück über der Kolbenöffnung)
* Dauer je Blase 4.2s – 7.4s (`--dur`), Versatz gestaffelt 0s – 3.0s (`--delay`)
* Keyframe:
  ```
  0%   { transform: translate(0,10px) scale(.5);   opacity: 0 }
  16%  { opacity: 1 }
  78%  { opacity: .92 }
  100% { transform: translate(-6px,-34px) scale(1.1); opacity: 0 }
  ```
* 2 der 8 Blasen als Kontur (`.bubble--ring`, `stroke-width: 2.6`)

### Reveal-on-Scroll

* Start: `opacity 0` · `translateY(24px)`
* Ende (`.in`): `opacity 1` · `translateY(0)` · `transition: .8s ease`
* Auslöser: `IntersectionObserver` · `threshold: 0.16` · einmalig

### Parallax

* Foto-Bänder: Verschiebung bis ±60px, an Scroll-Fortschritt gekoppelt
* `data-parallax`: Kolben `-0.05` · App-Icon-Kachel `-0.04` (Faktor auf die Distanz zur Viewport-Mitte)
* Technik: `requestAnimationFrame`, passives `scroll`-Listening; Nav-`.is-scrolled` ab `scrollY > 8`

### Weitere

| Element      | Bewegung                                                |
| ------------ | ------------------------------------------------------- |
| Karten-Hover | Foto `scale 1.06 → 1.12` · `1.1s ease`                  |
| Badge-Punkt  | `ping` · `box-shadow 0 → 12px` · `2s ease-out infinite` |
| Scroll-Label | `fadepulse` · `opacity .4 ↔ .9` · `2.4s`                |
| Nav          | Randfarbe blendet über `.3s` beim ersten Scrollen ein   |

### Reduced Motion

Bei `prefers-reduced-motion: reduce` stoppen Float, Blasen, Ping und Scroll-Puls;
Blasen bleiben sichtbar (`opacity 1`); Reveal-Elemente sind sofort da; Parallax und
Karten-Zoom sind abgeschaltet; `scroll-behavior` wird `auto`.

***

## 08 — Bildsprache

Großformatige Fotografie schafft das Scroll-Erlebnis. Motive sind
abstrakt-technisch, nie gestellt-korporativ.

### Motive

* **Code** — Editor, Terminal, farbige Syntax (Foto-Band 1, Karte 01).
* **Design** — Wireframes, Skizzen, Werkzeuge (Karte 02).
* **Mobil** — Gerät in der Hand, App-Kontext (Karte 03).
* **Horizont** — Erde / Weite als Marken-Metapher (Foto-Band 2).

### Behandlung

* Immer vollflächig, randlos, mittig beschnitten.
* Unter Text liegt die Abdunklungs-Rampe `rgba(6,16,14, .82 → .15 → .35)` von unten.
* Leichte Grundskalierung 1.06 (Karten) plus Parallax — nie hektisch.
* Keine Farbfilter, keine Duotone-Effekte, kein aufgesetztes Korn.

### Quellen

Aktuell Stockfotos von Unsplash, per Hotlink über `images.unsplash.com`
(lizenzfrei). Bei Bedarf herunterladen, nach `assets/img/` legen und die URLs in
`index.html` ersetzen.

```
photo-1498050108023-c5249f4df085   Code (Band 1)
photo-1461749280684-dccba630e2f6   Code / Karte 01
photo-1487014679447-9f8336841d58   Design / Karte 02
photo-1512941937669-90a1b58e7e9c   Mobil / Karte 03
photo-1451187580459-43490279c0fa   Erde / Band 2
Parameter: ?auto=format&fit=crop&w=1400–2400&q=80
```

***

## 09 — Sprache & Inhalt

Deutsch, „Du“, wenig Text. Ein Gedanke pro Abschnitt, kein Fachjargon, keine Superlative.

### Tonalität

* **Anrede:** durchgängig „Du“ / „dein“.
* **Länge:** Überschrift + ein Satz. Halbsätze sind erlaubt.
* **Haltung:** ruhig, konkret, selbstbewusst ohne Werbe-Ton.

### Feste Textbausteine

| Ort                  | Text                                                                                                                                                                         |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hero-Headline        | „Wir bauen, was als Nächstes kommt.“                                                                                                                                         |
| Hero-Unterzeile      | „Software, Web und Apps — aus einer Hand.“                                                                                                                                   |
| Statement            | siehe *01* — wörtlich, mit `<mark>` auf den drei Leistungen                                                                                                                  |
| Leistung 01          | Softwareentwicklung — „Robuste Systeme, die mitwachsen.“                                                                                                                     |
| Leistung 02          | Web Design — „Auftritte, die man sich merkt.“                                                                                                                                |
| Leistung 03          | App Entwicklung — „Mobile Erlebnisse, die bleiben.“                                                                                                                          |
| Padel-Eyebrow        | „Neu von Horizon Labs“                                                                                                                                                       |
| Padel-Text           | „Der Padel Counter ist die einfache App ohne Werbung und versteckte Kosten, die für noch mehr Spaß beim Padel spielen sorgt und eine einfache Unterstützung beim Spiel ist.“ |
| Padel-Status         | „Bald verfügbar“                                                                                                                                                             |
| Kontakt-Überschrift  | „Lass uns reden.“                                                                                                                                                            |
| CTA-Button (überall) | „Kontakt aufnehmen“                                                                                                                                                          |
| Kontakt / Footer     | [hello@hlabs.biz](mailto:hello@hlabs.biz)                                                                                                                                    |
| Footer               | „© 2026 Horizon Labs“                                                                                                                                                        |

### Schreibweisen

* „Padel Counter“ mit Leerzeichen, beide Wörter groß.
* Gedankenstrich als Halbgeviert „ — “ mit Leerzeichen.
* Feste Leerzeichen (`&nbsp;`) in „Web Design“, „App Entwicklung“, „Horizon Labs“,
  wo ein Umbruch stört.

***

## 10 — Barrierefreiheit

* **Kontrast:** Tinte `#16211F` auf Papier `#FBFAF8` und `#EEF4F2` auf `#05100E`
  liegen deutlich über AA. Coral nie für Text, nur als Unterstrich-Akzent.
* **Bewegung:** vollständige `prefers-reduced-motion`-Behandlung (siehe *07*).
* **Struktur:** `<section>` mit IDs, `scroll-margin-top: var(--nav-h)`, semantische
  Überschriften-Hierarchie.
* **Bilder:** dekorative Fotos `aria-hidden`; Logo mit `alt="Horizon Labs"`;
  Kolben-SVG mit `role="img"` + Label.
* **Fokus:** sichtbarer Fokusring (Teal) auf allen interaktiven Elementen.
* **Sprache:** `<html lang="de">`; `theme-color` `#05100E`.

***

## 11 — Assets & Technik

### Dateistruktur

```
index.html                    One-Pager
assets/css/styles.css          Design-System (Tokens, Komponenten, Motion)
assets/js/main.js              Nav-State · Reveal · Parallax
assets/img/logo-lockup.png     Bild-Wortmarke (Nav)
assets/img/logo.svg            Vektor-Kolben (Reserve)
favicon.svg                    Favicon
hlabs-logo.jpeg                Original-Lockup (Quelle)
brand-guide.html               interaktiver Leitfaden
brand-guide.md                 dieses Dokument
```

### Technik

* Rein statisch — kein Build-Schritt, keine Abhängigkeiten außer Google Fonts.
* Deployment auf jeden Static-Host (Cloudflare Pages, Netlify, GitHub Pages, S3 …).
* Setzt voraus: CSS `clamp()`, `backdrop-filter`, `IntersectionObserver`, SVG-`mask`.
* Lokale Vorschau: `python3 -m http.server 4173`.

### Design-Tokens (`:root` in `assets/css/styles.css`)

```css
:root{
  --bg:#fbfaf8;  --bg-soft:#efece6;
  --ink:#16211f; --ink-soft:#596763;
  --line:rgba(22,33,31,.14);
  --brand:#12a594; --brand-deep:#0b7d70; --brand-lite:#34d8c4;
  --coral:#ff6a4d;
  --dark-1:#0b1c19; --dark-2:#05100e;
  --nav-h:56px;
  --pad:clamp(22px,6vw,88px);
  --maxw:1180px;
  --f-head:"Montserrat","Futura","Inter",system-ui,sans-serif;
  --f-body:"Inter",system-ui,-apple-system,BlinkMacSystemFont,sans-serif;
}
```

### Kolben-Geometrie (SVG, `viewBox="0 0 200 272"`)

```
Lippe:  <rect x="65" y="90" width="70" height="12" rx="6"/>
Glas:   <path d="M85 100V150L30 250Q26 258 35 258H165Q174 258 170 250L115 150V100"
              stroke-width="13" fill="none" stroke-linejoin/​linecap="round"/>
Flüssigkeit: <path d="M56 198L38 248Q34 256 43 256H157Q166 256 162 248L144 198Z"/>
Negativ-Blasen (Maske): circle (101,214) r3.4 · (98,228) r2.8 · (103,240) r3
Aufsteigende Blasen: 8 × circle über y≈90, davon 2 als Ring (kein Fill, stroke 2.6)
```

