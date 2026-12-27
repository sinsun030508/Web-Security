"""서버 코드 검사의 라라벨 부분: 컨트롤러, 주소 파일, 설정, Blade 화면."""

import time

import pytest

from lab.code_check import SAMPLES, check_code, guess_lang


def action(body, inputs="Request $request", head="class ShopController extends Controller", before=""):
    code = f"<?php\nnamespace App\\Http\\Controllers;\n{head}\n{{\n{before}\n    public function show({inputs})\n    {{\n{body}\n    }}\n}}\n"
    return {(i.key, i.severity, i.line) for i in check_code(code, "ShopController.php").issues}


def keys(found):
    return {key for key, *_ in found}


@pytest.mark.parametrize("body, key", [
    ("return User::whereRaw(\"name = '{$request->name}'\")->get();", "sqli"),
    ("return DB::select('SELECT * FROM users WHERE name = \\'' . $request->input('name') . '\\'');", "sqli"),
    ("return User::orderByRaw($request->query('sort'))->get();", "sqli"),
    ("$sort = request('sort'); return User::query()->orderBy(DB::raw($sort))->get();", "sqli"),
    ("$sql = <<<SQL\nSELECT * FROM users WHERE name = '{$request->name}'\nSQL;\nreturn DB::connection('shop')->select($sql);", "sqli"),
    ("return redirect($request->next);", "redirect"),
    ("return redirect()->away(request()->input('next', '/'));", "redirect"),
    ("return response()->download(storage_path('files/' . $request->name));", "traversal"),
    ("return File::get(Storage::disk('local')->path($request['name']));", "traversal"),
    ("return file_get_contents('files/' . $request->get('name'));", "traversal"),
    ("return Http::timeout(5)->withHeaders(['a' => 'b'])->get($request->url_to_read)->body();", "ssrf"),
    ("return Process::run('ping -c 1 ' . $request->host)->output();", "cmdi"),
    ("system('ping ' . $request->host);", "cmdi"),
    ("return Blade::render($request->input('template'));", "ssti"),
    ("return '<h1>' . $request->word . '</h1>';", "xss"),
    ("return response(\"<p>{$request->word}</p>\");", "xss"),
    ("return unserialize($request->cookie('cart'));", "deserialize"),
    ("$request->file('photo')->move(public_path('photos'), $request->file('photo')->getClientOriginalName());", "upload"),
    ("$file = $request->file('photo'); $name = time() . '.' . $file->getClientOriginalExtension(); $file->storeAs('photos', $name, 'public');", "upload"),
    ("foreach ($request->input('ids') as $id) { DB::statement(\"DELETE FROM carts WHERE id = $id\"); }", "sqli"),
])
def test_request_value_reaches_sink(body, key):
    assert (key, "높음") in {(k, s) for k, s, _ in action(body)}


@pytest.mark.parametrize("body", [
    "return User::whereRaw('name = ?', [$request->name])->get();",
    "return DB::select('SELECT * FROM users WHERE name = ?', [$request->name]);",
    "return User::where('name', $request->name)->orderBy('id')->get();",
    "$sort = in_array($request->sort, ['id', 'name'], true) ? $request->sort : 'id'; return User::orderByRaw($sort)->get();",
    "$request->validate(['sort' => 'required|in:id,name']); return User::orderByRaw($request->sort . ' desc')->get();",
    "$data = $request->validate(['age' => ['required', 'integer']]); return DB::select('SELECT * FROM users WHERE age = ' . $data['age']);",
    "return DB::select('SELECT * FROM users WHERE age = ' . $request->integer('age'));",
    "return DB::select('SELECT * FROM users WHERE age = ' . (int) $request->age);",
    "return DB::select('SELECT * FROM users WHERE age = ' . (int) ($request->input('age') ?? 10));",
    "return redirect(['home' => '/', 'orders' => '/orders'][$request->next] ?? '/');",
    "return DB::table('a')->select(DB::raw('count(' . DB::getTablePrefix() . 'users.id) as total'))->get();",
    "return redirect('/orders/' . $request->id);",
    "return redirect()->route('orders', $request->only('page'));",
    "return redirect()->intended('/');",
    "return redirect($request->url() . '?done=1');",
    "return response()->download(storage_path('files/' . basename($request->name)));",
    "return Http::get('https://api.example/items/' . $request->id)->json();",
    "return Process::run(['ping', '-c', '1', $request->host])->output();",
    "return view('search', ['word' => $request->word]);",
    "return '<h1>' . e($request->word) . '</h1>';",
    "return response()->json(['word' => $request->word]);",
    "return unserialize($request->data, ['allowed_classes' => false]);",
    "$request->file('photo')->store('photos');",
    "$request->validate(['photo' => 'required|image|max:2048']); $request->file('photo')->storeAs('photos', $request->file('photo')->getClientOriginalName());",
    "$items = $this->items->search($request->word); return DB::select('SELECT 1 FROM t WHERE id = ' . count($items));",
    "$user->update($request->validated());",
    "$user->update($request->only(['name', 'email']));",
    "return view('a', ['password' => 'required|min:8']);",
])
def test_quiet_when_safe(body):
    assert not action(body)


@pytest.mark.parametrize("body, severity", [
    ("User::create($request->all());", "중간"),
    ("$data = $request->all(); $user->update($data);", "중간"),
    ("$request->user()->fill(request()->except('_token'))->save();", "중간"),
    ("$user = new User($request->all());", "중간"),
    ("$user->forceFill($request->input())->save();", "높음"),
    ("DB::table('users')->insert($request->all());", "높음"),
])
def test_mass_assignment(body, severity):
    assert action(body) == {("mass", severity, 8)}


def test_unsure_values_say_so():
    found = check_code("<?php\nclass Report extends Controller {\n  function a($name) { return DB::select(\"SELECT * FROM t WHERE name = '$name'\"); }\n}", "a.php").issues
    assert [(i.key, i.severity) for i in found] == [("sqli", "중간")] and "바깥에서 오는지" in found[0].why


def test_other_shapes():
    def found(code, name="a.php"):
        return {(i.key, i.severity) for i in check_code("<?php\n" + code, name).issues}
    assert found("class VerifyCsrfToken extends Middleware {\n protected $except = [\n '*',\n ];\n}") == {("csrf", "중간")}
    assert not found("class VerifyCsrfToken extends Middleware {\n protected $except = ['webhook/*'];\n}")
    assert found("$middleware->validateCsrfTokens(except: ['*']);") == {("csrf", "중간")}
    assert found("Route::post('/pay', [PayController::class, 'pay'])->withoutMiddleware([VerifyCsrfToken::class]);") == {("csrf", "낮음")}
    assert found("return ['debug' => true,\n];") == {("debug", "중간")} and found("return ['debug' => (bool) env('APP_DEBUG', true),\n];") == {("debug", "낮음")}
    assert not found("return ['debug' => (bool) env('APP_DEBUG', false),\n];")
    assert found("return ['http_only' => false];") == {("cookie", "중간")}
    assert found("return ['allowed_origins' => ['*'], 'supports_credentials' => true];") == {("cors", "중간")}
    assert not found("return ['allowed_origins' => ['*'], 'supports_credentials' => false];")
    assert found("class User extends Model {\n protected $guarded = [];\n}") == {("mass", "낮음")}
    assert found("try { a(); } catch (Exception $e) { return response()->json(['e' => $e->getTraceAsString()]); }") == {("errors", "중간")}


@pytest.mark.parametrize("body, inputs", [
    ("return Order::findOrFail($id);", "$id"),
    ("return view('o', ['order' => Order::with('items')->find($id)]);", "string $id"),
    ("$order = Order::where('id', $request->id)->first();\nreturn view('orders.show', compact('order'));", "Request $request"),
    ("return view('orders.show', compact('order'));", "Order $order"),
    ("$invoice->delete();\nreturn back();", "Invoice $invoice"),
])
def test_owner_not_checked(body, inputs):
    assert keys(action(body, inputs)) == {"owner"}


@pytest.mark.parametrize("body, inputs", [
    ("return auth()->user()->orders()->findOrFail($id);", "$id"),
    ("return Order::where('user_id', Auth::id())->findOrFail($id);", "$id"),
    ("$this->authorize('view', $order);\nreturn view('orders.show', compact('order'));", "Order $order"),
    ("Gate::authorize('view', $order);\nreturn $order;", "Order $order"),
    ("abort_if($order->user_id !== $request->user()->id, 403);\nreturn $order;", "Request $request, Order $order"),
    ("return Product::findOrFail($id);", "$id"),
    ("$order->update($request->validated());", "UpdateOrderRequest $request, Order $order"),
])
def test_owner_quiet(body, inputs):
    assert "owner" not in keys(action(body, inputs))


def test_owner_guards_and_routes():
    body = "return Order::findOrFail($id);"
    assert action(body, "$id") == {("owner", "중간", 8)}
    assert not action(body, "$id", "class AdminOrderController extends Controller")
    assert not action(body, "$id", before="    public function __construct() { $this->authorizeResource(Order::class); }")
    route = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/orders/{id}', function ($id) {\n    return Order::find($id);\n})"
    assert [(i.key, i.line) for i in check_code(route + "->middleware('auth');\n", "web.php").issues] == [("owner", 4)]
    assert not check_code(route + "->middleware('can:admin');\n", "web.php").issues


def blade(text, name="a.blade.php"):
    return [(i.deep, i.severity) for i in check_code(text, name).issues]


@pytest.mark.parametrize("text, expected", [
    ("<p>{!! request('word') !!}</p>", [("xss", "높음")]),
    ("<p>{!! old('word') !!}</p>", [("xss", "높음")]),
    ("<p>{!! $post->body !!}</p>", [("xss", "중간")]),
    ("<script>const word = {{ $word }};</script>", [("xss", "높음")]),
    ("<script>const word = '{{ $word }}';</script>", [("xss", "중간")]),
    ("<a onclick=\"follow('{{ $user->name }}')\">a</a>", [("xss", "높음")]),
    ("<div x-data=\"{ name: '{{ $user->name }}' }\"></div>", [("xss", "높음")]),
    ("<input value={{ $word }}>", [("xss", "높음")]),
    ("<a href=\"{{ request('next') }}\">a</a>", [("xss", "중간")]),
    ("<form method=\"POST\" action=\"{{ $user->id > 1 ? route('a') : route('b') }}\"><input name=\"a\"></form>", [("csrf", "중간")]),
    ("@php $rows = DB::select(\"SELECT * FROM t WHERE a = '\" . request('a') . \"'\"); @endphp\n<p>a</p>", [("sqli", "높음")]),
    ("<p><?= $_GET['a'] ?></p>", [("xss", "높음")]),
])
def test_blade_problems(text, expected):
    assert blade(text) == expected


@pytest.mark.parametrize("text", [
    "<p>{{ $post->body }}</p>",
    "<p title=\"{{ $post->title }}\">{!! nl2br(e($post->body)) !!}</p>",
    "{!! $posts->links() !!} {!! csrf_field() !!} {!! __('shop.hello') !!}",
    "{{-- {!! $old !!} --}} <!-- <form method=\"post\"> -->",
    "<script>const word = {{ Js::from($word) }}; const url = \"{{ route('home') }}\"; const all = @json($all);</script>",
    "<script type=\"text/x-template\"><p>{{ $word }}</p></script>",
    "<form method=\"POST\" action=\"/a\">\n  @csrf\n  @method('PUT')\n</form>",
    "<form method=\"get\"><input name=\"q\" value=\"{{ old('q', $q) }}\"></form>",
    "<p>@{{ message }}</p>",
    "<a href=\"{{ $post->url }}\">{{ $post->title }}</a>",
])
def test_blade_quiet(text):
    assert not blade(text)


def test_blade_is_found_when_pasted():
    assert guess_lang("@extends('layout')\n@section('body')\n<p>{!! $a !!}</p>\n@endsection") == "php"
    assert guess_lang("<form method=\"post\">@csrf</form>") == "php" and guess_lang("<p>{{ word|safe }}</p>") == "html"
    issue = check_code("<ul>\n@foreach ($a as $b)\n  <li>{!! $b->name !!}</li>\n@endforeach\n</ul>").issues[0]
    assert "tojson" not in issue.fix and "Js::from" in issue.fix
    assert issue.line == 3 and "{{ $b->name }}" in issue.good


def test_html_and_heredoc_around_php():
    code = "<p>It's here</p>\n<?php\n$a = <<<'EOT'\nDon't \"stop\"\nEOT;\necho $_GET['a'];\n?>\n<p>don't</p>\n"
    assert [(i.key, i.line) for i in check_code(code, "a.php").issues] == [("xss", 6)]


def test_sample_and_examples():
    issues = check_code(SAMPLES["php"], lang="php").issues
    assert {"sqli", "redirect", "mass", "owner"} <= {i.key for i in issues}
    assert "$pdo->prepare" in next(i.good for i in issues if i.line == 4) and "DB::select" in next(i.good for i in issues if i.line == 14)
    assert all(i.good for i in issues) and not any("안전" in i.source for i in issues)


def test_large_files_are_fast():
    began = time.perf_counter()
    method = "  public function a(Request $request, $id) {\n    $a = trim($request->a);\n    return Order::whereRaw(\"a = '$a'\")->find($id);\n  }\n"
    assert len(check_code("<?php\nclass A extends Controller {\n" + method * 2000 + "}", "a.php").issues) >= 2000
    for text in ("<?php " + "function a(" * 30000, "<?php " + "<<<A\n" * 60000, "<?" * 100000, "{!! " * 90000, "{{ $a " * 50000, "@php " * 70000,
                 "<?php " + "$request->" * 30000, "<?php Http::a()->" + "a()->" * 60000, "<?php Route::a; $a = " + "f(" * 100000, "<p " + "a=" * 100000 + "{{ $a }}"):
        check_code(text, "a.blade.php")
        check_code(text, "a.php")
    assert time.perf_counter() - began < 40
