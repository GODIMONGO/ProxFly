/* ProxFly — генератор QR-кодов без внешних зависимостей.
 *
 * Зачем: проект zero-dependency, а для включения 2FA нужен QR со ссылкой
 * otpauth:// — её надо просто отсканировать приложением-аутентификатором.
 *
 * Что поддерживается (ровно столько, сколько нужно под задачу):
 *   • режим кодирования — byte (8 бит), данные пишутся как UTF-8;
 *   • уровень коррекции ошибок — L / M / Q / H (по умолчанию M);
 *   • версии 1..10 (до 213 байт на уровне M — otpauth-ссылка это ~120-180 символов);
 *   • автоподбор версии и маски по штрафным очкам из ISO/IEC 18004.
 *
 * Реализация следует ISO/IEC 18004: Рид—Соломон в GF(256) с примитивным
 * многочленом 0x11D, чередование блоков, BCH(15,5) для формата и BCH(18,6)
 * для версии, восемь масок и четыре правила штрафов (N1=3, N2=3, N3=40, N4=10).
 *
 * Экспортируется как глобальный объект `QR` (браузер) и через module.exports
 * (чтобы матрицу можно было сверить с эталоном из Node).
 */
'use strict';

(function (root) {
  /* ── Таблицы версий 1..10 ───────────────────────────────────
   * Для каждой версии и уровня коррекции: сколько кодовых слов коррекции
   * приходится на блок и как данные разбиты на блоки (группа 1 + группа 2).
   * Формат: [ecPerBlock, blocks1, dataPerBlock1, blocks2, dataPerBlock2]. */
  const EC_BLOCKS = {
    L: [
      null,
      [7, 1, 19, 0, 0], [10, 1, 34, 0, 0], [15, 1, 55, 0, 0], [20, 1, 80, 0, 0], [26, 1, 108, 0, 0],
      [18, 2, 68, 0, 0], [20, 2, 78, 0, 0], [24, 2, 97, 0, 0], [30, 2, 116, 0, 0], [18, 2, 68, 2, 69],
    ],
    M: [
      null,
      [10, 1, 16, 0, 0], [16, 1, 28, 0, 0], [26, 1, 44, 0, 0], [18, 2, 32, 0, 0], [24, 2, 43, 0, 0],
      [16, 4, 27, 0, 0], [18, 4, 31, 0, 0], [22, 2, 38, 2, 39], [22, 3, 36, 2, 37], [26, 4, 43, 1, 44],
    ],
    Q: [
      null,
      [13, 1, 13, 0, 0], [22, 1, 22, 0, 0], [18, 2, 17, 0, 0], [26, 2, 24, 0, 0], [18, 2, 15, 2, 16],
      [24, 4, 19, 0, 0], [18, 2, 14, 4, 15], [22, 4, 18, 2, 19], [20, 4, 16, 4, 17], [24, 6, 19, 2, 20],
    ],
    H: [
      null,
      [17, 1, 9, 0, 0], [28, 1, 16, 0, 0], [22, 2, 13, 0, 0], [16, 4, 9, 0, 0], [22, 2, 11, 2, 12],
      [28, 4, 15, 0, 0], [26, 4, 13, 1, 14], [26, 4, 14, 2, 15], [24, 4, 12, 4, 13], [28, 6, 15, 2, 16],
    ],
  };

  /** Координаты центров выравнивающих узоров для версий 1..10. */
  const ALIGN_CENTERS = [
    null, [], [6, 18], [6, 22], [6, 26], [6, 30],
    [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
  ];

  /** Двухбитные коды уровней коррекции в блоке информации о формате. */
  const EC_FORMAT_BITS = { L: 1, M: 0, Q: 3, H: 2 };

  const MAX_VERSION = 10;
  const PENALTY_N1 = 3, PENALTY_N2 = 3, PENALTY_N3 = 40, PENALTY_N4 = 10;

  /* ── Арифметика в поле Галуа GF(256) ────────────────────────
   * Умножение «в лоб», без таблиц логарифмов: кодовых слов мало,
   * зато код короткий и его легко сверить со спецификацией. */

  /** Умножение двух байт в GF(256) по модулю x^8 + x^4 + x^3 + x^2 + 1. */
  function gfMul(x, y) {
    let z = 0;
    for (let i = 7; i >= 0; i--) {
      z = (z << 1) ^ ((z >>> 7) * 0x11d);
      z ^= ((y >>> i) & 1) * x;
    }
    return z & 0xff;
  }

  /** Порождающий многочлен Рида—Соломона степени `degree` (без старшего члена). */
  function rsDivisor(degree) {
    const result = new Uint8Array(degree);
    result[degree - 1] = 1;
    let root = 1;
    for (let i = 0; i < degree; i++) {
      for (let j = 0; j < degree; j++) {
        result[j] = gfMul(result[j], root);
        if (j + 1 < degree) result[j] ^= result[j + 1];
      }
      root = gfMul(root, 2);
    }
    return result;
  }

  /** Остаток от деления данных на порождающий многочлен — это и есть байты коррекции. */
  function rsRemainder(data, divisor) {
    const result = new Uint8Array(divisor.length);
    for (const b of data) {
      const factor = b ^ result[0];
      result.copyWithin(0, 1);
      result[result.length - 1] = 0;
      for (let i = 0; i < divisor.length; i++) result[i] ^= gfMul(divisor[i], factor);
    }
    return result;
  }

  /* ── Подготовка потока данных ───────────────────────────────── */

  /** Строка → массив байт в UTF-8 (без TextEncoder, чтобы работать где угодно). */
  function utf8Bytes(str) {
    const out = [];
    for (const ch of String(str)) {
      let cp = ch.codePointAt(0);
      if (cp < 0x80) out.push(cp);
      else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 63));
      else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
    }
    return out;
  }

  /** Сколько всего кодовых слов (данные + коррекция) помещается в версию. */
  function totalCodewords(version, ec) {
    const [ecPerBlock, b1, d1, b2, d2] = EC_BLOCKS[ec][version];
    return b1 * (d1 + ecPerBlock) + b2 * (d2 + ecPerBlock);
  }

  /** Сколько кодовых слов версии отведено под данные. */
  function dataCodewords(version, ec) {
    const [, b1, d1, b2, d2] = EC_BLOCKS[ec][version];
    return b1 * d1 + b2 * d2;
  }

  /** Разрядность поля «длина данных» в byte-режиме: до версии 9 — 8 бит, дальше 16. */
  function lengthBits(version) {
    return version < 10 ? 8 : 16;
  }

  /** Минимальная версия, в которую влезет `byteLen` байт при уровне `ec`. */
  function pickVersion(byteLen, ec, minVersion, maxVersion) {
    for (let v = minVersion; v <= maxVersion; v++) {
      const capacity = dataCodewords(v, ec) * 8 - 4 - lengthBits(v);
      if (byteLen * 8 <= capacity) return v;
    }
    return 0;
  }

  /** Байты данных → полный поток кодовых слов версии (заголовок, хвост, добивка). */
  function buildDataCodewords(bytes, version, ec) {
    const capacity = dataCodewords(version, ec);
    const bits = [];
    const push = (value, width) => {
      for (let i = width - 1; i >= 0; i--) bits.push((value >>> i) & 1);
    };

    push(0b0100, 4);                    // индикатор byte-режима
    push(bytes.length, lengthBits(version));
    for (const b of bytes) push(b, 8);

    // Терминатор (до четырёх нулей) и выравнивание до целого байта.
    const capacityBits = capacity * 8;
    for (let i = 0; i < 4 && bits.length < capacityBits; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    const out = new Uint8Array(capacity);
    for (let i = 0; i < bits.length; i++) out[i >>> 3] |= bits[i] << (7 - (i & 7));
    // Хвост добивается чередованием 0xEC / 0x11 — так требует стандарт.
    for (let i = bits.length / 8, pad = 0; i < capacity; i++, pad++) out[i] = pad % 2 === 0 ? 0xec : 0x11;
    return out;
  }

  /** Разбиение на блоки, расчёт коррекции и чередование в итоговый поток. */
  function interleave(data, version, ec) {
    const [ecPerBlock, b1, d1, b2, d2] = EC_BLOCKS[ec][version];
    const divisor = rsDivisor(ecPerBlock);
    const blocks = [];
    let offset = 0;
    for (const [count, size] of [[b1, d1], [b2, d2]]) {
      for (let i = 0; i < count; i++) {
        const chunk = data.subarray(offset, offset + size);
        offset += size;
        blocks.push({ data: chunk, ec: rsRemainder(chunk, divisor) });
      }
    }

    const result = new Uint8Array(totalCodewords(version, ec));
    let pos = 0;
    const maxData = Math.max(d1, d2);
    for (let i = 0; i < maxData; i++) {
      for (const block of blocks) if (i < block.data.length) result[pos++] = block.data[i];
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (const block of blocks) result[pos++] = block.ec[i];
    }
    return result;
  }

  /* ── Построение матрицы модулей ─────────────────────────────── */

  /**
   * Холст QR-кода: сама матрица модулей плюс карта служебных зон,
   * в которые нельзя писать данные и которые не маскируются.
   */
  function createCanvas(version) {
    const size = version * 4 + 17;
    const modules = [];
    const reserved = [];
    for (let y = 0; y < size; y++) {
      modules.push(new Uint8Array(size));
      reserved.push(new Uint8Array(size));
    }
    return { size, modules, reserved, version };
  }

  /** Запись служебного модуля: значение + пометка «сюда данные не кладём». */
  function setFunction(c, x, y, dark) {
    if (x < 0 || y < 0 || x >= c.size || y >= c.size) return;
    c.modules[y][x] = dark ? 1 : 0;
    c.reserved[y][x] = 1;
  }

  /** Поисковый узор 7×7 с разделителем вокруг; (cx, cy) — его центр. */
  function drawFinder(c, cx, cy) {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy)); // «шахматное» расстояние
        setFunction(c, cx + dx, cy + dy, dist !== 2 && dist <= 3);
      }
    }
  }

  /** Выравнивающий узор 5×5 с центром в (cx, cy). */
  function drawAlignment(c, cx, cy) {
    for (let dy = -2; dy <= 2; dy++) {
      for (let dx = -2; dx <= 2; dx++) {
        setFunction(c, cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }
  }

  /** Все служебные узоры: поисковые, синхронизирующие, выравнивающие, формат, версия. */
  function drawFunctionPatterns(c, ec) {
    const size = c.size;

    for (let i = 0; i < size; i++) {
      const dark = i % 2 === 0;
      setFunction(c, 6, i, dark); // вертикальная синхрополоса
      setFunction(c, i, 6, dark); // горизонтальная синхрополоса
    }

    drawFinder(c, 3, 3);
    drawFinder(c, size - 4, 3);
    drawFinder(c, 3, size - 4);

    const centers = ALIGN_CENTERS[c.version];
    for (const cy of centers) {
      for (const cx of centers) {
        // Углы, занятые поисковыми узорами, пропускаем.
        const atFinder = (cx === 6 && cy === 6) ||
          (cx === 6 && cy === size - 7) || (cx === size - 7 && cy === 6);
        if (!atFinder) drawAlignment(c, cx, cy);
      }
    }

    // Зоны информации о формате резервируем заранее, рисуя заглушку с маской 0:
    // так помечаются ровно те модули, которые формат и занимает, — ни одним больше.
    // Реальные биты лягут поверх, когда маска будет выбрана.
    drawFormatInfo(c, ec, 0);

    drawVersionInfo(c);
  }

  /** Блок информации о версии (только для версий ≥ 7), код BCH(18,6). */
  function drawVersionInfo(c) {
    if (c.version < 7) return;
    let rem = c.version;
    for (let i = 0; i < 12; i++) rem = ((rem << 1) ^ ((rem >>> 11) * 0x1f25)) & 0xfff;
    const bits = (c.version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1;
      const a = c.size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunction(c, a, b, dark); // блок справа сверху
      setFunction(c, b, a, dark); // зеркальный блок слева снизу
    }
  }

  /** Информация о формате (уровень коррекции + маска), код BCH(15,5). */
  function drawFormatInfo(c, ec, mask) {
    const data = (EC_FORMAT_BITS[ec] << 3) | mask;
    let rem = data;
    for (let i = 0; i < 10; i++) rem = ((rem << 1) ^ ((rem >>> 9) * 0x537)) & 0x3ff;
    const bits = (((data << 10) | rem) ^ 0x5412) & 0x7fff;
    const bit = (i) => ((bits >>> i) & 1) === 1;

    // Первая копия — вокруг левого верхнего поискового узора.
    for (let i = 0; i <= 5; i++) setFunction(c, 8, i, bit(i));
    setFunction(c, 8, 7, bit(6));
    setFunction(c, 8, 8, bit(7));
    setFunction(c, 7, 8, bit(8));
    for (let i = 9; i < 15; i++) setFunction(c, 14 - i, 8, bit(i));

    // Вторая копия — снизу слева и справа сверху.
    for (let i = 0; i < 8; i++) setFunction(c, c.size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) setFunction(c, 8, c.size - 15 + i, bit(i));
    setFunction(c, 8, c.size - 8, true);
  }

  /** Раскладка кодовых слов «змейкой» по парам столбцов справа налево. */
  function drawCodewords(c, codewords) {
    let i = 0;
    for (let right = c.size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5; // столбец 6 занят синхрополосой — перескакиваем
      for (let vert = 0; vert < c.size; vert++) {
        for (let j = 0; j < 2; j++) {
          const x = right - j;
          const upward = ((right + 1) & 2) === 0;
          const y = upward ? c.size - 1 - vert : vert;
          if (!c.reserved[y][x] && i < codewords.length * 8) {
            c.modules[y][x] = (codewords[i >>> 3] >>> (7 - (i & 7))) & 1;
            i++;
          }
        }
      }
    }
  }

  /** Условие инверсии модуля для маски `mask` (формулы из таблицы 10 стандарта). */
  function maskCondition(mask, x, y) {
    switch (mask) {
      case 0: return (x + y) % 2 === 0;
      case 1: return y % 2 === 0;
      case 2: return x % 3 === 0;
      case 3: return (x + y) % 3 === 0;
      case 4: return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
      case 5: return ((x * y) % 2) + ((x * y) % 3) === 0;
      case 6: return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
      default: return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
    }
  }

  /** Наложение или снятие маски (операция обратна самой себе). */
  function applyMask(c, mask) {
    for (let y = 0; y < c.size; y++) {
      for (let x = 0; x < c.size; x++) {
        if (!c.reserved[y][x] && maskCondition(mask, x, y)) c.modules[y][x] ^= 1;
      }
    }
  }

  /* ── Штрафные очки: по ним выбирается лучшая маска ──────────── */

  /** Добавить длину серии в историю из семи последних серий. */
  function finderHistoryAdd(runLength, history, size) {
    if (history[0] === 0) runLength += size; // светлая рамка перед самой первой серией
    history.pop();
    history.unshift(runLength);
  }

  /** Сколько раз в истории серий встретился узор 1:1:3:1:1 с широким полем. */
  function finderCount(history) {
    const n = history[1];
    const core = n > 0 && history[2] === n && history[3] === n * 3 && history[4] === n && history[5] === n;
    return (core && history[0] >= n * 4 && history[6] >= n ? 1 : 0) +
      (core && history[6] >= n * 4 && history[0] >= n ? 1 : 0);
  }

  /** Закрыть последнюю серию (добавив светлую рамку) и досчитать узоры. */
  function finderTerminate(runColor, runLength, history, size) {
    if (runColor) {
      finderHistoryAdd(runLength, history, size);
      runLength = 0;
    }
    runLength += size;
    finderHistoryAdd(runLength, history, size);
    return finderCount(history);
  }

  /** Суммарный штраф матрицы по правилам N1..N4 (меньше — лучше). */
  function penaltyScore(c) {
    const size = c.size;
    const m = c.modules;
    let score = 0;

    // N1 + N3 по строкам и по столбцам.
    for (let pass = 0; pass < 2; pass++) {
      for (let a = 0; a < size; a++) {
        let runColor = 0;
        let runLength = 0;
        const history = [0, 0, 0, 0, 0, 0, 0];
        for (let b = 0; b < size; b++) {
          const value = pass === 0 ? m[a][b] : m[b][a];
          if (value === runColor) {
            runLength++;
            if (runLength === 5) score += PENALTY_N1;
            else if (runLength > 5) score++;
          } else {
            finderHistoryAdd(runLength, history, size);
            if (!runColor) score += finderCount(history) * PENALTY_N3;
            runColor = value;
            runLength = 1;
          }
        }
        score += finderTerminate(runColor, runLength, history, size) * PENALTY_N3;
      }
    }

    // N2: каждый одноцветный квадрат 2×2.
    for (let y = 0; y < size - 1; y++) {
      for (let x = 0; x < size - 1; x++) {
        const v = m[y][x];
        if (v === m[y][x + 1] && v === m[y + 1][x] && v === m[y + 1][x + 1]) score += PENALTY_N2;
      }
    }

    // N4: перекос доли тёмных модулей относительно 50 %.
    let dark = 0;
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) dark += m[y][x];
    const total = size * size;
    const k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
    score += k * PENALTY_N4;
    return score;
  }

  /* ── Публичный API ──────────────────────────────────────────── */

  /**
   * Закодировать строку в QR-код.
   * @param {string} text — что кодируем (например, ссылка otpauth://).
   * @param {object} [opts] — { ec: 'L'|'M'|'Q'|'H', minVersion, maxVersion, mask }.
   *   mask задаётся только для тестов; по умолчанию выбирается по штрафным очкам.
   * @returns {{ size:number, version:number, mask:number, ec:string, modules:number[][] }}
   *   modules — матрица 0/1 по строкам, modules[y][x]; 1 — тёмный модуль.
   */
  function encode(text, opts) {
    const o = opts || {};
    const ec = o.ec || 'M';
    if (!EC_BLOCKS[ec]) throw new Error('QR: неизвестный уровень коррекции ' + ec);

    const minVersion = Math.max(1, o.minVersion || 1);
    const maxVersion = Math.min(MAX_VERSION, o.maxVersion || MAX_VERSION);
    const bytes = utf8Bytes(text);
    const version = pickVersion(bytes.length, ec, minVersion, maxVersion);
    if (!version) {
      throw new Error(`QR: ${bytes.length} байт не помещается в версию ${maxVersion} (уровень ${ec})`);
    }

    const codewords = interleave(buildDataCodewords(bytes, version, ec), version, ec);

    const c = createCanvas(version);
    drawFunctionPatterns(c, ec);
    drawCodewords(c, codewords);

    let mask = o.mask;
    if (mask === undefined || mask === null) {
      // Перебираем все восемь масок и берём с наименьшим штрафом.
      let best = Infinity;
      mask = 0;
      for (let i = 0; i < 8; i++) {
        applyMask(c, i);
        drawFormatInfo(c, ec, i);
        const score = penaltyScore(c);
        if (score < best) {
          best = score;
          mask = i;
        }
        applyMask(c, i); // снимаем маску перед следующей примеркой
      }
    }
    if (mask < 0 || mask > 7) throw new Error('QR: маска должна быть от 0 до 7');

    applyMask(c, mask);
    drawFormatInfo(c, ec, mask);

    const modules = c.modules.map((row) => Array.from(row));
    return { size: c.size, version, mask, ec, modules };
  }

  /**
   * Отрисовать QR в SVG-разметку.
   * @param {string} text — что кодируем.
   * @param {object} [opts] — опции encode() плюс:
   *   border — ширина светлого поля в модулях (по умолчанию 4, как требует стандарт;
   *            без него многие сканеры код не читают),
   *   scale  — размер модуля в пикселях (по умолчанию 6),
   *   dark / light — цвета модулей.
   * @returns {string} готовый <svg>.
   */
  function toSvg(text, opts) {
    const o = opts || {};
    const qr = encode(text, o);
    const border = o.border === undefined ? 4 : Math.max(0, o.border);
    const scale = o.scale === undefined ? 6 : o.scale;
    const dark = o.dark || '#000000';
    const light = o.light || '#ffffff';
    const dim = qr.size + border * 2;

    // Все тёмные модули — одним путём: так разметка компактнее и рисуется быстрее.
    const path = [];
    for (let y = 0; y < qr.size; y++) {
      for (let x = 0; x < qr.size; x++) {
        if (qr.modules[y][x]) path.push(`M${x + border} ${y + border}h1v1h-1z`);
      }
    }

    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" ` +
      `width="${dim * scale}" height="${dim * scale}" shape-rendering="crispEdges">` +
      `<rect width="${dim}" height="${dim}" fill="${light}"/>` +
      `<path d="${path.join('')}" fill="${dark}"/></svg>`;
  }

  /**
   * Тот же SVG, но как data-URI — можно подставить прямо в src у <img>.
   * @returns {string} строка вида data:image/svg+xml;base64,…
   */
  function toDataUrl(text, opts) {
    const svg = toSvg(text, opts);
    // Разметка чисто ASCII, поэтому btoa безопасен.
    const b64 = typeof btoa === 'function'
      ? btoa(svg)
      : Buffer.from(svg, 'binary').toString('base64');
    return 'data:image/svg+xml;base64,' + b64;
  }

  /**
   * Нарисовать QR на готовом <canvas>. Размер холста подгоняется под код.
   * @param {HTMLCanvasElement} canvas — куда рисуем.
   * @param {string} text — что кодируем.
   * @param {object} [opts] — как у toSvg().
   * @returns {object} результат encode() — версия, маска, размер.
   */
  function toCanvas(canvas, text, opts) {
    const o = opts || {};
    const qr = encode(text, o);
    const border = o.border === undefined ? 4 : Math.max(0, o.border);
    const scale = o.scale === undefined ? 6 : o.scale;
    const dim = (qr.size + border * 2) * scale;

    canvas.width = dim;
    canvas.height = dim;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = o.light || '#ffffff';
    ctx.fillRect(0, 0, dim, dim);
    ctx.fillStyle = o.dark || '#000000';
    for (let y = 0; y < qr.size; y++) {
      for (let x = 0; x < qr.size; x++) {
        if (qr.modules[y][x]) ctx.fillRect((x + border) * scale, (y + border) * scale, scale, scale);
      }
    }
    return qr;
  }

  const QR = { encode, toSvg, toDataUrl, toCanvas, MAX_VERSION };

  root.QR = QR;
  if (typeof module !== 'undefined' && module.exports) module.exports = QR;
})(typeof globalThis !== 'undefined' ? globalThis : this);
