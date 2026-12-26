# hromada

**Зашифрована P2P-мережа без сервера для Node.js та AI-агентів.**

[English](https://github.com/Olexan-art/hromada/blob/main/README.md) · Українська

Ваш ноутбук, машина з GPU і Raspberry Pi знаходять одне одного (у локальній мережі, через пробиття NAT або через
relay), доводять, хто вони, і спілкуються з наскрізним шифруванням: виклики, стріми, файли. Без вашого сервера, без
відкритого порту, без тунельного сервісу, без акаунта.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Olexan-art/hromada/main/docs/demo-two-computers-dark.gif">
  <img alt="Два комп'ютери: hromada init і invite на gpu-box, join, members і top на ноутбуці" src="https://raw.githubusercontent.com/Olexan-art/hromada/main/docs/demo-two-computers-light.gif">
</picture>

```ts
import { createMesh, joinMesh } from "hromada/mesh";
const home = await createMesh({ dir: "./mesh-laptop", name: "laptop" });       // заснувати мережу (ключі створюються самі)
const invite = home.createInvite();                                            // "hromada://..." один пристрій, 10 хвилин
const gpu = await joinMesh(invite, { dir: "./mesh-gpu", name: "gpu", caps: ["gpu"] }); // на іншому комп'ютері
// (дві папки, щоб приклад працював як є на одній машині; на двох комп'ютерах кожен зазвичай тримає "./mesh")
gpu.serve("infer", () => true, (from, body) => ({ from: from.name, echo: body }));   // тут буде ваша модель
const answer = await home.callAny({ cap: "gpu" }, "infer", { prompt: "hi" }); // найменш зайнятий учасник з GPU; перемикання при збої
console.log(answer);                                                           // { from: 'laptop', echo: { prompt: 'hi' } }
await gpu.stop(); await home.stop();
```

**Приклади, які можна запустити:** [examples/](https://github.com/Olexan-art/hromada/tree/main/examples) - домашня GPU з ноутбука, файл, де передається лише змінене,
воркери, що підстраховують один одного, повідомлення «білд готовий»; кожен - ціла програма на 20-30 рядків.

## Локальний MCP-сервер з іншого комп'ютера

<img alt="hromada mcp expose на gpu-box; AI-клієнт ноутбука звертається до нього через hromada mcp bridge" src="https://raw.githubusercontent.com/Olexan-art/hromada/main/docs/demo-mcp.gif">

```sh
# на комп'ютері, де є MCP-сервер
npx hromada init --name gpu-box
npx hromada mcp expose --as files --cmd "python my_mcp_server.py" --allow laptop
npx hromada invite                     # один рядок, діє 10 хвилин, лише один раз
# на ноутбуці
npx hromada join hromada://... --name laptop
# у конфігурації MCP вашого AI-клієнта:   "command": "npx", "args": ["hromada", "mcp", "bridge", "--server", "files"]
```

## Надіслати файл (передається лише змінене)

```sh
npx hromada drop receive --into ~/inbox          # на комп'ютері-отримувачі (працює постійно)
npx hromada drop send ./video.mp4 --to nas         # після редагування знову: підуть лише змінені шматки
```

Немає спільної мережі? `npx hromada relay` на будь-якому сервері, до якого мають доступ обидва, потім `--relay host:41819`
усюди (публічний релей: `relay --token T`, учасники `--relay-token T` або `HROMADA_RELAY_TOKEN` з обох боків). `npx hromada invite --qr` показує запрошення QR-кодом.

Міст закріплює пристрій, яким скористався вперше (інший учасник, що оголосить `files`, ніколи не отримає вашу сесію);
сервер бачить лише змінні на кшталт PATH/HOME (`--env KEY` передає більше), тож ваші API-ключі лишаються на місці. `--tools read_file,list_dir` відкриває лише ці
інструменти (обмежує `tools/list` і `tools/call`; інші методи MCP, як-от `resources/read` і `prompts/get`, проходять - обмеження для них заплановані в 5.4); міст закріплює й описи інструментів сервера (змінений опис блокує виклики до `--accept-tools`), а кожен
виклик потрапляє в журнал (`--audit calls.jsonl`).

Міст (bridge) запускається там, де клієнт очікує сервер, і передає його stdio через мережу. `npx hromada top` показує,
хто підключений і як (LAN, напряму, DHT, relay), затримку та МБ/с; засновник може звідти відкликати учасника.

## Що ви отримуєте

| | |
|---|---|
| **Ідентичність** | Кожен пристрій має ключ і посвідчення (credential), підписане засновником мережі. Учасників знають за id пристрою, ніколи за адресою. |
| **Рукостискання** | Noise XX (`Noise_XX_25519_ChaChaPoly_SHA256`, перевірено на тестовому векторі cacophony), обидва привітання прив'язані як prologue. |
| **Канал** | Кадри AES-256-GCM (JS XChaCha20-Poly1305 там, де AES-GCM немає), одностороння зміна ключа кожні 100 тис. кадрів / 5 хв / 16 ГіБ. |
| **Пошук учасників** | Широкомовлення в кожній підмережі LAN (приватний маячок, що змінюється), адреси засновника, ваш власний relay, Hyperswarm DHT (за бажанням). З'єднання через relay саме переходить на пряме, щойно воно з'являється. |
| **Спілкування** | `call` / `serve` (rpc), `callAny` за можливостями з перемиканням при збої, бінарні стріми зі зворотним тиском, файли з докачуванням, один файл одразу з кількох учасників із перевіркою за підписаним маніфестом. |
| **Приватність** | `hideIdentity` (5.1): зі спільним ключем мережі (Noise XXpsk0) сторонній, що підключився, не дізнається нічого, навіть хто цей пристрій. |
| **Членство** | Одноразові запрошення (рядок близько 260 символів), імена й можливості, відкликання всіх ідентичностей пристрою (підписане, передається від учасника до учасника), 8 ідентичностей на пристрій для процесів, відкритих одночасно. |
| **Сумісність** | Протокол (`pv-lan/1`) незмінний з версії 1.0; доповнення узгоджуються. 5.0 протестовано з 3.6.1, 3.9, 4.0 і 4.3. |

## Вимірювання

| Що | Результат | Умови |
|---|---|---|
| Пропускна здатність стріму, AES-256-GCM | **~500 МБ/с** (504 і 543 МБ/с; один прогін із трьох — 196) | 2 процеси на одній машині, TCP loopback, записи по 1 МБ, 400 МБ, AMD Ryzen 9 8945HS, Node 22.22, Windows 11 |
| Пропускна здатність стріму, JS XChaCha20-Poly1305 | 134 МБ/с | те саме, `xchacha` (учасник без AES-GCM) |
| Файл, одна машина | 195 МБ/с | 100 МБ випадкових байтів, з диска на диск із SHA-256, шматки по 1 МБ, 16 у польоті |
| Файл через канал із затримкою 50 мс | 107 МБ/с | те саме через локальний проксі, що тримає кожен байт 25 мс в кожен бік |
| Накладні витрати фреймінгу | 0,1 % | байтів у мережі на байт файлу |
| Relay → напряму, два реальні комп'ютери | пряме з'єднання через 0,5 с після ввімкнення пошуку в LAN; 0 із 33 викликів втрачено під час перемикання | два ПК з Windows в одній Wi-Fi мережі, `tools/field-check` |

Відтворити: `npm ci && npx tsx bench/wire.ts 400` (додайте `xchacha` для JS-шифру) і
`npx tsx bench/files.ts <файл на 100 МБ> 50 16 1024` (затримка в мс, вікно, розмір шматка в КБ). Між двома комп'ютерами
кожна сторона шифрує лише свою половину, тож обмеженням зазвичай є мережа.

## Коли НЕ варто використовувати hromada

- **Щоб приховати від мережі, хто з ким спілкується.** Пряме з'єднання показує IP-адресу іншій стороні, DHT показує її
  всім у темі, relay бачить обидві. Для цього потрібен Tor або VPN.
- **У браузерах чи мобільних застосунках.** Лише Node.js (Electron працює).
- **Тисячі учасників в одній мережі або відкрите публічне членство.** Бібліотека створена для ваших власних пристроїв
  і пристроїв команди.
- **Там, де обов'язковий незалежний аудит безпеки.** Його ще не було (див. SECURITY.md).
- **Коли досить звичайного HTTPS API**: один сервер, до якого всі мають доступ, простіший.

## Нове у 5.9

- Тисячі дрібних викликів поспіль більше не обривають з'єднання: понад ліміт повідомлень учасника сповільнюють, і на
  кожен виклик приходить відповідь (`stats().slowed` це рахує).
- Ліміти на вхідні файли діють і тоді, коли багато файлів пропонують одночасно, а місце звільняється після будь-якого
  завершення.
- З'єднання відкривається приблизно вп'ятеро швидше: рукостискання використовує вбудовану криптографію Node, а де її
  бракує — `@noble`.

## Нове у 5.8

- Два комп'ютери, що дзвонять один одному одночасно з різних адрес, зберігають одне з'єднання (5.7.1 могла втратити
  обидва).
- Швидкий рівний потік більше не обривається як «флуд»; дрібні записи йдуть разом (до 7 разів швидше по 512 байтів).
- Коли з'являється кращий канал, потік або файл на старому доходить до кінця; `PvStream.cut` відрізняє обірваний
  потік від завершеного.
- `stop()` відправляє вже записане; `start()` не зависає на порту, який Windows тримає для себе; мережа з DHT
  стартує одразу й без інтернету; відмова relay приходить одразу.
- Поруч із LAN-з'єднанням DHT більше не дзвонить тому самому комп'ютеру знову і знову, а коли LAN-з'єднання зникає,
  DHT-з'єднання повертається за мить (`node.onGone`, `SwarmLink.refresh()`).

Протокол не змінився в жодній із них. Усе в [CHANGELOG.md](https://github.com/Olexan-art/hromada/blob/main/CHANGELOG.md).

## Модулі

| Імпорт | Що |
|---|---|
| `hromada/mesh` | `createMesh` (5.7.2: `onEnroll` — власник впускає кожен пристрій), `joinMesh` (`onWaiting`), `createInviteOffline`, `decodeInvite`, `exportFounder` і `restoreFounder` (5.7.2: резервна копія засновника під паролем); `Mesh`: `createInvite` (5.7.2: `until`), `renew` і `untilOf` (5.7.2), `expires`, `serve`, `call`, `callAny`, `members`, `advertise`, `revoke`, `rtt` |
| `hromada/mcp` | `exposeMcp`, `bridgeMcp` (і команди `hromada mcp ...`) |
| `hromada` | `PeerNode`, ядро: `handle`/`sendMsg`, `call`/`serve`, `openStream`/`onStream`, `sendFile`, `share`/`fetchFile`, `links()`, `stats()`, `stop(flushMs)` і `onGone` (5.8); посвідчення; `HromadaError` із `.hint` |
| `hromada/relay` | `startRelay`, `relayDial`, `relayRoom`: запустіть власний relay будь-де, куди мають доступ обидві сторони |
| `hromada/hyperswarm` | `SwarmLink` (5.8: `refresh()`), `swarmTopic`, `privateTopic` (потрібен необов'язковий `hyperswarm`) |
| `hromada/testing` | `testDevice`, `ISSUER_PUB`, `issue`, `memoryPair`: для ваших власних тестів |

Кожна помилка має стабільний `code` і `hint` з порадою, що робити (`ERROR_HINTS`). Для агентів і LLM:
[AGENTS.md](https://github.com/Olexan-art/hromada/blob/main/AGENTS.md) і [llms.txt](https://github.com/Olexan-art/hromada/blob/main/llms.txt). Мережевий протокол: [PROTOCOL.md](https://github.com/Olexan-art/hromada/blob/main/PROTOCOL.md). Модель загроз і ліміти:
[SECURITY.md](https://github.com/Olexan-art/hromada/blob/main/SECURITY.md), останній аудит: [docs/AUDIT-5.0.md](https://github.com/Olexan-art/hromada/blob/main/docs/AUDIT-5.0.md). Зміни: [CHANGELOG.md](https://github.com/Olexan-art/hromada/blob/main/CHANGELOG.md).
Ці документи — англійською.

## Розробка

```sh
npm ci && npm test        # 196 тестів, близько хвилини; npm run typecheck, npm run lint, npm run build
```

Node 22.15 або новіший. Залежності: `@noble/ciphers`, `@noble/curves`, `@noble/hashes` (точні версії); `hyperswarm`
лише для `hromada/hyperswarm`. hromada виросла з вбудованої мережі застосунку GLLmolfar. Ліцензія: Apache-2.0.
