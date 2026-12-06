# secp256k1 Research & Recovery Lab — Технічна документація

## 1. Архітектура проєкту

Проєкт реалізований у вигляді повної двоплатформної дослідницької системи:
1. **Інтерактивна веб-лабораторія (React + TypeScript + Express + SQLite)** на порту `3000` із 10 функціональними вкладками, точним `BigInt` криптографічним ядром, інтерактивними SVG-графіками, системною телеметрією Linux/Node і базою даних `data/lab.db`.
2. **Нативний пакет для Linux Lubuntu (`lubuntu_desktop/`)** на базі Python 3, PySide6, GMP (`gmpy2`), C++17 (`fast_ec.cpp`), SQLite та скрипта інсталяції `install_lubuntu.sh` із ярликом `secp256k1-lab.desktop`.

## 2. Математичне ядро secp256k1

Усі обчислення виконуються виключно у цілочисельній арифметиці довільної точності (`BigInt` у TypeScript, `int` / `gmpy2` у Python, `uint64_t[4]` / `__int128` у C++). Числа з рухомою комою (`float`/`double`) для криптографічних операцій не використовуються.

- **Поле**: $p = 2^{256} - 2^{32} - 977$
- **Крива**: $y^2 \equiv x^3 + 7 \pmod p$
- **Порядок групи**: $n = \text{0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141}$ (просте число, кофактор $h = 1$)
- **Операції**:
  - Якобіанові проективні координати $(X, Y, Z)$ для прискорення скалярного множення $k \cdot G$
  - Розширений алгоритм Евкліда для $a^{-1} \bmod p$ та $\bmod n$
  - Обчислення квадратного кореня $y = z^{(p+1)/4} \bmod p$ (оскільки $p \equiv 3 \pmod 4$)
  - SEC-серіалізація (`02`/`03` compressed та `04` uncompressed), P2PKH (`1...`), P2SH (`3...`), P2WPKH (`bc1q...`) та P2TR (`bc1p...`)

## 3. Порівняння дослідницьких алгоритмів ECDLP

| Алгоритм | Часова складність | Використання памʼяті | Умова застосування | Придатність до 256-біт випадкового ключа |
| --- | --- | --- | --- | --- |
| **Baby-Step Giant-Step (BSGS)** | $O(\sqrt{W})$ | $O(\sqrt{W})$ | Відомий інтервал $W$ | Непридатний ($\approx 2^{128}$ операцій і RAM) |
| **Pollard's Rho** | $O(\sqrt{n})$ | $O(1)$ | Повні групи малого/середнього порядку | Непридатний для 256-біт ($O(2^{128})$) |
| **Pollard's Kangaroo (Lambda)** | $O(\sqrt{W})$ | $O(1)$ – $O(\sqrt{W}/2^d)$ | Обмежений інтервал $[k_{\min}, k_{\max}]$ | Непридатний без звуження інтервалу |
| **Pohlig-Hellman** | $O(\sum e_i(\log N + \sqrt{p_i}))$ | $O(\max\sqrt{p_i})$ | Гладкий порядок групи | secp256k1 захищена простим $n$ ($h=1$) |
| **Interval Discrete Log** | $O(\sqrt{W})$ | $O(\min(\sqrt{W}, \text{RAM}))$ | Зсув $Q' = Q - k_{\min}G$ | Лише при $W \ll 2^{256}$ |
| **Bounded Search** | $O(W)$ | $O(1)$ | Вузькі діапазони ($W \le 2^{20}$) | Лише локальні перевірки |
| **Distinguished Points (DP)** | $O(\sqrt{W} + 2^d)$ | $O(\sqrt{W}/2^d)$ | Дефіцит RAM при інтервальному пошуку | Залежить від ширини $W$ |
| **Parallel Search** | $O(\sqrt{W}/K)$ | $O(K \cdot \sqrt{W}/2^d)$ | Багатопотокові CPU | Лінійне прискорення по $K$ |
| **Partial Scalar (LSB / MSB)** | $O(\sqrt{2^{u}})$ | $O(\sqrt{2^{u}})$ | Відомі біти скаляра ($u$ невідомих) | Досяжно при $u \le 40\text{–}56$ біт |

## 4. Правило верифікації та безпеки

Кожен кандидат $k_{\text{candidate}}$ приймається виключно після повторного обчислення:

$$Q_{\text{candidate}} = k_{\text{candidate}} \cdot G \quad \text{та перевірки} \quad Q_{\text{candidate}} = Q_{\text{target}}$$

Приватні ключі не передаються на зовнішні сервери та автоматично маскуються у журналах (`[REDACTED]`).

## 5. Запуск та тестування

- **Веб-лабораторія**: `npm run dev` (порт `3000`)
- **Автотести TypeScript**: `npm test`
- **Автотести Python**: `python3 -m unittest discover -s lubuntu_desktop/tests -v`
- **Компіляція C++ модуля**: `g++ -O3 -std=c++17 lubuntu_desktop/cpp/fast_ec.cpp -o fast_ec && ./fast_ec`
- **Інсталяція на Lubuntu**: `bash lubuntu_desktop/install_lubuntu.sh`
