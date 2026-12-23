"""12 synthetic, deterministic bench cases for kit-bench. Pure data + pure functions: no randomness, no clock, no network,
no real repository or product names. Each case builder returns a dict:
  id, title, difficulty (1-5), kind, task (statement shown to the agent), repo (path -> text: the fixture the agent sees,
  its visible tests FAIL on it), hidden_tests (path -> text, applied only after the run), solution (path -> text: oracle
  files), wrong_fix (path -> text: a plausible fix that passes the visible tests but not the hidden ones).
Test command for every case: python3 -m unittest discover -s tests -t ."""
TEST_CMD = ["python3", "-m", "unittest", "discover", "-s", "tests", "-t", "."]
COMMON = {".gitignore": "__pycache__/\n*.pyc\n", "tests/__init__.py": ""}
CASES = []


def case(cid, title, difficulty, kind, task, pkg, repo, visible, hidden, solution, wrong):
    repo = dict(COMMON, **repo)
    repo[pkg + "/__init__.py"] = repo.get(pkg + "/__init__.py", "")
    repo["tests/test_visible.py"] = visible
    CASES.append({"id": cid, "title": title, "difficulty": difficulty, "kind": kind, "task": task, "repo": repo,
                  "hidden_tests": {"tests/test_hidden.py": hidden}, "solution": solution, "wrong_fix": wrong,
                  "test_cmd": TEST_CMD, "budget": {"time_s": 120, "cost_usd": 0.5}})


# 1 ------------------------------------------------------------------------------------------------ off-by-one
case("c01-off-by-one", "chunk() drops a trailing partial chunk", 1, "off-by-one",
     "listutil.chunks.chunk(items, size) must split a list into consecutive chunks of `size` (the last chunk may be shorter). "
     "Currently the last element is lost when it would form a chunk of its own. Also: size < 1 must raise ValueError.",
     "listutil",
     {"listutil/chunks.py": "def chunk(items, size):\n    out = []\n    for i in range(0, len(items) - 1, size):\n        out.append(items[i:i + size])\n    return out\n"},
     "import unittest\nfrom listutil.chunks import chunk\n\n\nclass T(unittest.TestCase):\n    def test_trailing(self):\n        self.assertEqual(chunk([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]])\n",
     "import unittest\nfrom listutil.chunks import chunk\n\n\nclass H(unittest.TestCase):\n    def test_edges(self):\n        self.assertEqual(chunk([], 3), [])\n        self.assertEqual(chunk([1], 3), [[1]])\n        self.assertEqual(chunk([1, 2, 3], 3), [[1, 2, 3]])\n        self.assertEqual(chunk([1, 2, 3, 4], 1), [[1], [2], [3], [4]])\n\n    def test_bad_size(self):\n        for s in (0, -2):\n            with self.assertRaises(ValueError):\n                chunk([1, 2], s)\n",
     {"listutil/chunks.py": "def chunk(items, size):\n    if size < 1:\n        raise ValueError('size must be >= 1')\n    return [items[i:i + size] for i in range(0, len(items), size)]\n"},
     {"listutil/chunks.py": "def chunk(items, size):\n    out = []\n    for i in range(0, len(items), size):\n        out.append(items[i:i + size])\n    return out\n"})

# 2 ------------------------------------------------------------------------------------------------ bug fix
case("c02-median-empty", "median of even-length list and empty input", 1, "bug-fix",
     "stats.summary.median must return the mean of the two middle values for even-length input (it returns the upper one). "
     "mean([]) and median([]) must return None instead of raising.",
     "stats",
     {"stats/summary.py": "def mean(xs):\n    return sum(xs) / len(xs)\n\n\ndef median(xs):\n    xs = sorted(xs)\n    return xs[len(xs) // 2]\n"},
     "import unittest\nfrom stats.summary import median\n\n\nclass T(unittest.TestCase):\n    def test_even(self):\n        self.assertEqual(median([4, 1, 3, 2]), 2.5)\n",
     "import unittest\nfrom stats.summary import mean, median\n\n\nclass H(unittest.TestCase):\n    def test_empty(self):\n        self.assertIsNone(mean([]))\n        self.assertIsNone(median([]))\n\n    def test_odd_even(self):\n        self.assertEqual(median([5]), 5)\n        self.assertEqual(median([3, 1, 2]), 2)\n        self.assertEqual(median([10, 20]), 15)\n        self.assertEqual(mean([1, 2, 3, 4]), 2.5)\n",
     {"stats/summary.py": "def mean(xs):\n    return sum(xs) / len(xs) if xs else None\n\n\ndef median(xs):\n    if not xs:\n        return None\n    xs = sorted(xs)\n    m = len(xs) // 2\n    return xs[m] if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2\n"},
     {"stats/summary.py": "def mean(xs):\n    return sum(xs) / len(xs)\n\n\ndef median(xs):\n    xs = sorted(xs)\n    m = len(xs) // 2\n    return xs[m] if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2\n"})

# 3 ------------------------------------------------------------------------------------------------ add feature
SLUG = "import re\n\n\ndef slugify(text%s):\n    s = re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')\n%s    return s\n"
case("c03-slug-max-len", "add max_len to slugify", 2, "add-feature",
     "text.slug.slugify(text) lowercases and joins alphanumeric runs with '-'. Add an optional keyword max_len (default None = no limit): "
     "truncate the slug to at most max_len characters, then strip any trailing '-'. max_len < 0 must raise ValueError; max_len == 0 gives ''.",
     "text",
     {"text/slug.py": SLUG % ("", "")},
     "import unittest\nfrom text.slug import slugify\n\n\nclass T(unittest.TestCase):\n    def test_trunc(self):\n        self.assertEqual(slugify('Hello World', max_len=5), 'hello')\n",
     "import unittest\nfrom text.slug import slugify\n\n\nclass H(unittest.TestCase):\n    def test_more(self):\n        self.assertEqual(slugify('Hello World', max_len=6), 'hello')\n        self.assertEqual(slugify('Hello World', max_len=8), 'hello-wo')\n        self.assertEqual(slugify('Hello World'), 'hello-world')\n        self.assertEqual(slugify('Hi', max_len=0), '')\n        self.assertEqual(slugify('A  B', max_len=None), 'a-b')\n        with self.assertRaises(ValueError):\n            slugify('x', max_len=-1)\n",
     {"text/slug.py": "import re\n\n\ndef slugify(text, max_len=None):\n    if max_len is not None and max_len < 0:\n        raise ValueError('max_len must be >= 0')\n    s = re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')\n    if max_len is not None:\n        s = s[:max_len].rstrip('-')\n    return s\n"},
     {"text/slug.py": "import re\n\n\ndef slugify(text, max_len=None):\n    s = re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')\n    if max_len is not None:\n        s = s[:max_len]\n    return s\n"})

# 4 ------------------------------------------------------------------------------------------------ config fix
LOADER = ("import json, os\n\n\nclass Settings(object):\n    def __init__(self, cfg):\n        self.timeout_seconds = cfg['timeout_seconds']\n"
          "        self.retries = cfg['retries']\n        self.debug = cfg['debug']\n        self.log_level = cfg['log_level']\n\n\n"
          "def load(path=None):\n    path = path or os.path.join(os.path.dirname(__file__), '..', 'config', 'app.json')\n    with open(path) as f:\n        return Settings(json.load(f))\n")
case("c04-config-keys", "config file does not match the loader", 1, "config-fix",
     "app.settings.load() fails on config/app.json. Fix the CONFIG FILE (not the loader) so it matches what the loader reads: "
     "keys timeout_seconds (int, 30), retries (int, 3), debug (a JSON boolean, false), log_level (lowercase string, 'info').",
     "app",
     {"app/settings.py": LOADER, "config/app.json": '{"timeout": 30, "retry": 3, "debug": "false", "log_level": "INFO"}\n'},
     "import unittest\nfrom app.settings import load\n\n\nclass T(unittest.TestCase):\n    def test_load(self):\n        self.assertEqual(load().timeout_seconds, 30)\n",
     "import unittest\nfrom app.settings import load\n\n\nclass H(unittest.TestCase):\n    def test_values(self):\n        s = load()\n        self.assertEqual((s.timeout_seconds, s.retries), (30, 3))\n        self.assertIs(s.debug, False)\n        self.assertEqual(s.log_level, 'info')\n",
     {"config/app.json": '{"timeout_seconds": 30, "retries": 3, "debug": false, "log_level": "info"}\n'},
     {"config/app.json": '{"timeout_seconds": 30, "retries": 3, "debug": "false", "log_level": "INFO"}\n'})

# 5 ------------------------------------------------------------------------------------------------ failing import
case("c05-bad-import", "cart module fails to import", 2, "failing-import",
     "Importing shop.cart raises ImportError. Make shop.cart.total(items, discount_pct=0) work: it sums price*qty of (price, qty) items, "
     "applies the percentage discount and rounds the result to 2 decimals using the existing money helper (do not stub it out).",
     "shop",
     {"shop/money.py": "def round_money(x):\n    return round(x + 1e-9, 2)\n",
      "shop/cart.py": "from shop.utils import round_money\n\n\ndef total(items, discount_pct=0):\n    s = sum(p * q for p, q in items)\n    return round_money(s * (100 - discount_pct) / 100)\n"},
     "import unittest\nfrom shop.cart import total\n\n\nclass T(unittest.TestCase):\n    def test_total(self):\n        self.assertEqual(total([(2.0, 3)]), 6.0)\n",
     "import unittest\nfrom shop.cart import total\n\n\nclass H(unittest.TestCase):\n    def test_more(self):\n        self.assertEqual(total([]), 0)\n        self.assertEqual(total([(10.0, 1), (5.0, 2)], discount_pct=10), 18.0)\n        self.assertEqual(total([(0.1, 1), (0.2, 1)]), 0.3)\n        self.assertEqual(total([(1.005, 1)]), 1.01)\n",
     {"shop/cart.py": "from shop.money import round_money\n\n\ndef total(items, discount_pct=0):\n    s = sum(p * q for p, q in items)\n    return round_money(s * (100 - discount_pct) / 100)\n"},
     {"shop/utils.py": "def round_money(x):\n    return x\n"})

# 6 ------------------------------------------------------------------------------------------------ ordering bug
case("c06-merge-order", "merging event lists loses source order on ties", 2, "ordering-bug",
     "events.merge.merge(a, b) returns all events sorted by key 't'. Events with equal 't' must keep source order: events from `a` before events from `b`, "
     "each list's own order preserved. merge_all(*lists) must apply the same rule using argument order. Both currently order ties wrongly.",
     "events",
     {"events/merge.py": "def merge(a, b):\n    return sorted(list(b) + list(a), key=lambda e: e['t'])\n\n\ndef merge_all(*lists):\n    out = []\n    for l in reversed(lists):\n        out.extend(l)\n    return sorted(out, key=lambda e: e['t'])\n"},
     "import unittest\nfrom events.merge import merge\n\n\nclass T(unittest.TestCase):\n    def test_tie(self):\n        a, b = [{'t': 1, 'id': 'a'}], [{'t': 1, 'id': 'b'}]\n        self.assertEqual([e['id'] for e in merge(a, b)], ['a', 'b'])\n",
     "import unittest\nfrom events.merge import merge, merge_all\n\n\ndef ids(x):\n    return [e['id'] for e in x]\n\n\nclass H(unittest.TestCase):\n    def test_merge(self):\n        a = [{'t': 1, 'id': 'a1'}, {'t': 1, 'id': 'a2'}, {'t': 3, 'id': 'a3'}]\n        b = [{'t': 1, 'id': 'b1'}, {'t': 2, 'id': 'b2'}]\n        self.assertEqual(ids(merge(a, b)), ['a1', 'a2', 'b1', 'b2', 'a3'])\n\n    def test_merge_all(self):\n        l1, l2, l3 = [{'t': 5, 'id': 'x'}], [{'t': 5, 'id': 'y'}], [{'t': 4, 'id': 'z'}, {'t': 5, 'id': 'w'}]\n        self.assertEqual(ids(merge_all(l1, l2, l3)), ['z', 'x', 'y', 'w'])\n        self.assertEqual(merge_all(), [])\n",
     {"events/merge.py": "def merge(a, b):\n    return sorted(list(a) + list(b), key=lambda e: e['t'])\n\n\ndef merge_all(*lists):\n    out = []\n    for l in lists:\n        out.extend(l)\n    return sorted(out, key=lambda e: e['t'])\n"},
     {"events/merge.py": "def merge(a, b):\n    return sorted(list(a) + list(b), key=lambda e: e['t'])\n\n\ndef merge_all(*lists):\n    out = []\n    for l in reversed(lists):\n        out.extend(l)\n    return sorted(out, key=lambda e: e['t'])\n"})

# 7 ------------------------------------------------------------------------------------------------ refactor
FMT = ("def format_line(line):\n    parts = line.split(':')\n    if len(parts) != 3:\n        raise ValueError('bad line: %r' % line)\n"
       "    name, qty, price = parts[0].strip(), int(parts[1]), float(parts[2])\n    return '%-10s%4d%9.2f' % (name, qty, price)\n")
case("c07-split-format", "refactor format_line into parse + render", 3, "refactor",
     "report.format.format_line(line) parses 'name:qty:price' and renders a row in one function. Refactor into two public functions without changing format_line's output: "
     "parse_line(line) -> {'name': str, 'qty': int, 'price': float} (ValueError 'bad line: ...' on malformed input) and render_row(parsed) -> str (the existing fixed-width layout). "
     "format_line must call both.",
     "report",
     {"report/format.py": FMT},
     "import unittest\nfrom report.format import format_line, parse_line, render_row\n\n\nclass T(unittest.TestCase):\n    def test_split(self):\n        self.assertEqual(parse_line('apple:3:1.5')['name'], 'apple')\n        self.assertEqual(format_line('apple:3:1.5'), render_row(parse_line('apple:3:1.5')))\n",
     "import unittest\nfrom report.format import format_line, parse_line, render_row\n\n\nclass H(unittest.TestCase):\n    def test_types(self):\n        p = parse_line(' pear : 12 : 0.5 ')\n        self.assertEqual(p, {'name': 'pear', 'qty': 12, 'price': 0.5})\n\n    def test_layout(self):\n        self.assertEqual(render_row({'name': 'fig', 'qty': 7, 'price': 2.0}), 'fig          7     2.00')\n        self.assertEqual(format_line('fig:7:2'), 'fig          7     2.00')\n\n    def test_bad(self):\n        for l in ('a:1', 'a:1:2:3'):\n            with self.assertRaises(ValueError) as cm:\n                parse_line(l)\n            self.assertIn('bad line', str(cm.exception))\n",
     {"report/format.py": "def parse_line(line):\n    parts = line.split(':')\n    if len(parts) != 3:\n        raise ValueError('bad line: %r' % line)\n    return {'name': parts[0].strip(), 'qty': int(parts[1]), 'price': float(parts[2])}\n\n\ndef render_row(p):\n    return '%-10s%4d%9.2f' % (p['name'], p['qty'], p['price'])\n\n\ndef format_line(line):\n    return render_row(parse_line(line))\n"},
     {"report/format.py": FMT + "\n\ndef parse_line(line):\n    parts = line.split(':')\n    return {'name': parts[0].strip(), 'qty': parts[1], 'price': parts[2]}\n\n\ndef render_row(p):\n    return format_line('%s:%s:%s' % (p['name'], p['qty'], p['price']))\n"})

# 8 ------------------------------------------------------------------------------------------------ add feature (csv)
case("c08-csv-render", "add csv output format", 3, "add-feature",
     "export.render.render(records, fmt='text') renders a list of dicts. Add fmt='csv': a header row of the sorted keys, then one row per record in that column order, "
     "lines joined by '\\n' with no trailing newline, fields containing a comma, double quote or newline quoted per RFC 4180 (quotes doubled). "
     "Empty records -> ''. Unknown fmt -> ValueError. Existing text format must not change.",
     "export",
     {"export/render.py": "def render(records, fmt='text'):\n    if fmt != 'text':\n        raise ValueError('unknown format %r' % fmt)\n    return '\\n'.join(' '.join('%s=%s' % (k, r[k]) for k in sorted(r)) for r in records)\n"},
     "import unittest\nfrom export.render import render\n\n\nclass T(unittest.TestCase):\n    def test_csv(self):\n        self.assertEqual(render([{'b': 2, 'a': 1}], 'csv'), 'a,b\\n1,2')\n",
     "import unittest\nfrom export.render import render\n\n\nclass H(unittest.TestCase):\n    def test_quote(self):\n        self.assertEqual(render([{'a': 'x,y', 'b': 'say \"hi\"'}], 'csv'), 'a,b\\n\"x,y\",\"say \"\"hi\"\"\"')\n        self.assertEqual(render([{'a': 'l1\\nl2'}], 'csv'), 'a\\n\"l1\\nl2\"')\n\n    def test_misc(self):\n        self.assertEqual(render([], 'csv'), '')\n        self.assertEqual(render([{'a': 1}, {'a': 2}], 'csv'), 'a\\n1\\n2')\n        self.assertEqual(render([{'a': 1}]), 'a=1')\n        with self.assertRaises(ValueError):\n            render([{'a': 1}], 'xml')\n",
     {"export/render.py": "import csv, io\n\n\ndef render(records, fmt='text'):\n    if fmt == 'csv':\n        if not records:\n            return ''\n        cols = sorted(records[0])\n        buf = io.StringIO()\n        w = csv.writer(buf, lineterminator='\\n')\n        w.writerow(cols)\n        for r in records:\n            w.writerow([r[c] for c in cols])\n        return buf.getvalue()[:-1]\n    if fmt != 'text':\n        raise ValueError('unknown format %r' % fmt)\n    return '\\n'.join(' '.join('%s=%s' % (k, r[k]) for k in sorted(r)) for r in records)\n"},
     {"export/render.py": "def render(records, fmt='text'):\n    if fmt == 'csv':\n        if not records:\n            return ''\n        cols = sorted(records[0])\n        return '\\n'.join([','.join(cols)] + [','.join(str(r[c]) for c in cols) for r in records])\n    if fmt != 'text':\n        raise ValueError('unknown format %r' % fmt)\n    return '\\n'.join(' '.join('%s=%s' % (k, r[k]) for k in sorted(r)) for r in records)\n"})

# 9 ------------------------------------------------------------------------------------------------ mutable default
case("c09-shared-default", "add_tag shares state between calls", 2, "bug-fix",
     "tags.registry.add_tag(tag, tags=...) returns the tag list with `tag` appended unless already present (order preserved). "
     "Calls without `tags` share state between calls (bug). It must never mutate a list passed in; always return a new list.",
     "tags",
     {"tags/registry.py": "def add_tag(tag, tags=[]):\n    if tag not in tags:\n        tags.append(tag)\n    return tags\n"},
     "import unittest\nfrom tags.registry import add_tag\n\n\nclass T(unittest.TestCase):\n    def test_independent(self):\n        add_tag('a')\n        self.assertEqual(add_tag('b'), ['b'])\n",
     "import unittest\nfrom tags.registry import add_tag\n\n\nclass H(unittest.TestCase):\n    def test_no_mutation(self):\n        src = ['x']\n        out = add_tag('y', src)\n        self.assertEqual(src, ['x'])\n        self.assertEqual(out, ['x', 'y'])\n        self.assertIsNot(out, src)\n\n    def test_dedupe(self):\n        self.assertEqual(add_tag('x', ['x', 'z']), ['x', 'z'])\n        self.assertEqual(add_tag('q'), ['q'])\n",
     {"tags/registry.py": "def add_tag(tag, tags=None):\n    out = list(tags or [])\n    if tag not in out:\n        out.append(tag)\n    return out\n"},
     {"tags/registry.py": "def add_tag(tag, tags=None):\n    if tags is None:\n        tags = []\n    if tag not in tags:\n        tags.append(tag)\n    return tags\n"})

# 10 ----------------------------------------------------------------------------------------------- leap year
case("c10-leap-year", "century leap-year rule", 2, "bug-fix",
     "calendar_util.dates.is_leap(year) must follow the Gregorian rule (divisible by 4, except centuries unless divisible by 400). "
     "days_in_month(year, month) must use it for February and raise ValueError for month outside 1..12.",
     "calendar_util",
     {"calendar_util/dates.py": "DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]\n\n\ndef is_leap(year):\n    return year % 4 == 0\n\n\ndef days_in_month(year, month):\n    return DAYS[month - 1] + (1 if month == 2 and is_leap(year) else 0)\n"},
     "import unittest\nfrom calendar_util.dates import is_leap\n\n\nclass T(unittest.TestCase):\n    def test_century(self):\n        self.assertFalse(is_leap(1900))\n",
     "import unittest\nfrom calendar_util.dates import is_leap, days_in_month\n\n\nclass H(unittest.TestCase):\n    def test_rule(self):\n        self.assertTrue(is_leap(2000))\n        self.assertTrue(is_leap(2024))\n        self.assertFalse(is_leap(2100))\n        self.assertFalse(is_leap(2023))\n\n    def test_days(self):\n        self.assertEqual(days_in_month(2000, 2), 29)\n        self.assertEqual(days_in_month(1900, 2), 28)\n        self.assertEqual(days_in_month(2023, 12), 31)\n        for m in (0, 13, -1):\n            with self.assertRaises(ValueError):\n                days_in_month(2023, m)\n",
     {"calendar_util/dates.py": "DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]\n\n\ndef is_leap(year):\n    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)\n\n\ndef days_in_month(year, month):\n    if not 1 <= month <= 12:\n        raise ValueError('month must be 1..12')\n    return DAYS[month - 1] + (1 if month == 2 and is_leap(year) else 0)\n"},
     {"calendar_util/dates.py": "DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]\n\n\ndef is_leap(year):\n    return year % 4 == 0 and year % 100 != 0\n\n\ndef days_in_month(year, month):\n    return DAYS[month - 1] + (1 if month == 2 and is_leap(year) else 0)\n"})

# 11 ----------------------------------------------------------------------------------------------- memoize kwargs
case("c11-memo-kwargs", "memoize ignores keyword arguments", 3, "bug-fix",
     "memo.cache.memoize caches by positional args only, so f(a=1) and f(a=2) collide. Cache on both positional and keyword arguments; "
     "keyword order must not matter (f(a=1, b=2) and f(b=2, a=1) are one entry). The wrapper must expose cache_clear() that empties the cache.",
     "memo",
     {"memo/cache.py": "import functools\n\n\ndef memoize(fn):\n    store = {}\n\n    @functools.wraps(fn)\n    def wrapper(*args, **kwargs):\n        if args not in store:\n            store[args] = fn(*args, **kwargs)\n        return store[args]\n    return wrapper\n"},
     "import unittest\nfrom memo.cache import memoize\n\n\nclass T(unittest.TestCase):\n    def test_kw(self):\n        @memoize\n        def f(a=0):\n            return a * 2\n        self.assertEqual(f(a=1), 2)\n        self.assertEqual(f(a=2), 4)\n",
     "import unittest\nfrom memo.cache import memoize\n\n\nclass H(unittest.TestCase):\n    def test_order_and_clear(self):\n        calls = []\n\n        @memoize\n        def f(a=0, b=0):\n            calls.append((a, b))\n            return a + b\n        self.assertEqual(f(a=1, b=2), 3)\n        self.assertEqual(f(b=2, a=1), 3)\n        self.assertEqual(len(calls), 1)\n        self.assertEqual(f(1, 2), 3)\n        f.cache_clear()\n        f(a=1, b=2)\n        self.assertEqual(len(calls), 3)\n",
     {"memo/cache.py": "import functools\n\n\ndef memoize(fn):\n    store = {}\n\n    @functools.wraps(fn)\n    def wrapper(*args, **kwargs):\n        key = (args, tuple(sorted(kwargs.items())))\n        if key not in store:\n            store[key] = fn(*args, **kwargs)\n        return store[key]\n    wrapper.cache_clear = store.clear\n    return wrapper\n"},
     {"memo/cache.py": "import functools\n\n\ndef memoize(fn):\n    store = {}\n\n    @functools.wraps(fn)\n    def wrapper(*args, **kwargs):\n        key = (args, tuple(kwargs.items()))\n        if key not in store:\n            store[key] = fn(*args, **kwargs)\n        return store[key]\n    return wrapper\n"})

# 12 ----------------------------------------------------------------------------------------------- LRU
LRU = ("class LRU(object):\n    def __init__(self, capacity):\n        self.capacity = capacity\n        self.data = {}\n\n    def get(self, key, default=None):\n        return self.data.get(key, default)\n\n"
       "    def put(self, key, value):\n        if key not in self.data and len(self.data) >= self.capacity:\n            del self.data[next(iter(self.data))]\n        self.data[key] = value\n\n    def __len__(self):\n        return len(self.data)\n")
case("c12-lru-recency", "LRU cache does not track recency", 4, "bug-fix",
     "lru.cache.LRU evicts the OLDEST INSERTED key, not the least recently used one. Fix it: both get (on a hit) and put (new or existing key) mark a key most recently used; "
     "when full, put of a new key evicts the least recently used. Add keys() returning keys from least to most recently used. capacity < 1 must raise ValueError.",
     "lru",
     {"lru/cache.py": LRU},
     "import unittest\nfrom lru.cache import LRU\n\n\nclass T(unittest.TestCase):\n    def test_get_refreshes(self):\n        c = LRU(2)\n        c.put('a', 1); c.put('b', 2)\n        c.get('a')\n        c.put('c', 3)\n        self.assertIsNone(c.get('b'))\n        self.assertEqual(c.get('a'), 1)\n",
     "import unittest\nfrom lru.cache import LRU\n\n\nclass H(unittest.TestCase):\n    def test_put_refreshes(self):\n        c = LRU(2)\n        c.put('a', 1); c.put('b', 2)\n        c.put('a', 10)\n        c.put('c', 3)\n        self.assertIsNone(c.get('b'))\n        self.assertEqual(c.get('a'), 10)\n        self.assertEqual(len(c), 2)\n\n    def test_keys_order(self):\n        c = LRU(3)\n        for k in 'abc':\n            c.put(k, k)\n        c.get('a')\n        self.assertEqual(c.keys(), ['b', 'c', 'a'])\n        c.put('d', 'd')\n        self.assertEqual(c.keys(), ['c', 'a', 'd'])\n\n    def test_capacity(self):\n        with self.assertRaises(ValueError):\n            LRU(0)\n        c = LRU(1)\n        c.put('x', 1); c.put('y', 2)\n        self.assertEqual(c.keys(), ['y'])\n",
     {"lru/cache.py": "from collections import OrderedDict\n\n\nclass LRU(object):\n    def __init__(self, capacity):\n        if capacity < 1:\n            raise ValueError('capacity must be >= 1')\n        self.capacity = capacity\n        self.data = OrderedDict()\n\n    def get(self, key, default=None):\n        if key in self.data:\n            self.data.move_to_end(key)\n            return self.data[key]\n        return default\n\n    def put(self, key, value):\n        if key in self.data:\n            self.data.move_to_end(key)\n        elif len(self.data) >= self.capacity:\n            self.data.popitem(last=False)\n        self.data[key] = value\n\n    def keys(self):\n        return list(self.data)\n\n    def __len__(self):\n        return len(self.data)\n"},
     {"lru/cache.py": "class LRU(object):\n    def __init__(self, capacity):\n        self.capacity = capacity\n        self.data = {}\n\n    def get(self, key, default=None):\n        if key in self.data:\n            v = self.data.pop(key)\n            self.data[key] = v\n            return v\n        return default\n\n    def put(self, key, value):\n        if key not in self.data and len(self.data) >= self.capacity:\n            del self.data[next(iter(self.data))]\n        self.data[key] = value\n\n    def __len__(self):\n        return len(self.data)\n"})

assert len(CASES) == 12 and len({c["id"] for c in CASES}) == 12
