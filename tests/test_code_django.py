import time

import pytest

from lab.code_check import check_code


def found(text):
    result = check_code(text, "a.py", "python")
    assert not result.error
    return [(i.key, i.line) for i in result.issues]


VIEW = "from django.shortcuts import get_object_or_404, redirect, render\n"


@pytest.mark.parametrize("text, key, line", [
    ('def a(request):\n    q = request.GET["q"]\n    return Order.objects.extra(where=[f"name = \'{q}\'"])', "sqli", 3),
    ('def a(request):\n    return Order.objects.annotate(v=RawSQL(f"SELECT x FROM y WHERE z = \'{request.GET[\'q\']}\'", []))', "sqli", 2),
    ('def a(request):\n    return format_html(f"<b>{request.GET[\'q\']}</b>")', "xss", 2),
    ('def a(request, name):\n    return HttpResponse(f"<p>{name}</p>")', "xss", 2),
    ('def a(request, order_id):\n    return render(request, "o.html", {"o": get_object_or_404(Order, pk=order_id)})', "owner", 2),
    ('@login_required\ndef a(request, order_id):\n    return render(request, "o.html", {"o": Order.objects.get(id=order_id)})', "owner", 3),
    ('def a(request, order_id):\n    return render(request, "o.html", {"o": Order.objects.filter(pk=order_id).first()})', "owner", 2),
    ("class A(LoginRequiredMixin, DetailView):\n    model = Order", "owner", 2),
    ("class A(generics.RetrieveAPIView):\n    queryset = Order.objects.all()\n    permission_classes = [IsAuthenticated]", "owner", 2),
    ('class A(forms.ModelForm):\n    class Meta:\n        model = User\n        fields = "__all__"', "mass", 4),
    ('ALLOWED_HOSTS = ["*"]', "hosts", 1),
    ("CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True", "cors", 1),
    ('SESSION_SERIALIZER = "django.contrib.sessions.serializers.PickleSerializer"', "deserialize", 1),
    ('PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]', "storage", 1),
    ('MIDDLEWARE = [\n    "django.contrib.sessions.middleware.SessionMiddleware",\n]', "csrf", 1),
])
def test_django(text, key, line):
    assert (key, line) in found(text)


@pytest.mark.parametrize("text", [
    'def a(request):\n    return Order.objects.extra(where=["name = %s"], params=[request.GET["q"]])',
    'def a(request):\n    return format_html("<b>{}</b>", request.GET["q"])',
    'def a(request, order_id):\n    return render(request, "o.html", {"o": get_object_or_404(Order, pk=order_id, user=request.user)})',
    'def a(request, order_id):\n    order = get_object_or_404(Order, pk=order_id)\n    if order.user != request.user:\n        raise Http404\n    return render(request, "o.html", {"o": order})',
    '@staff_member_required\ndef a(request, order_id):\n    return render(request, "o.html", {"o": Order.objects.get(id=order_id)})',
    'def a(request, article_id):\n    return render(request, "o.html", {"o": get_object_or_404(Article, pk=article_id)})',
    "class A(LoginRequiredMixin, DetailView):\n    model = Order\n    def get_queryset(self):\n        return self.request.user.orders.all()",
    "class A(PermissionRequiredMixin, DetailView):\n    model = Order",
    "class A(DetailView):\n    model = Article",
    "class A(generics.RetrieveAPIView):\n    queryset = Order.objects.all()\n    permission_classes = [IsOwner]",
    "class A(generics.RetrieveAPIView):\n    queryset = Order.objects.all()",
    "class A(View):\n    def post(self, request, *args, **kwargs):\n        return self.get(self.request, *self.args, **self.kwargs)",
    'def a(request):\n    return Order.objects.filter(**{"name": request.GET["q"]})',
    'ALLOWED_HOSTS = ["shop.example"]\nCORS_ALLOW_ALL_ORIGINS = True\nPASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher", "django.contrib.auth.hashers.MD5PasswordHasher"]',
    'MIDDLEWARE = [\n    "django.contrib.sessions.middleware.SessionMiddleware",\n    "django.middleware.csrf.CsrfViewMiddleware",\n]',
])
def test_safe_django(text):
    assert not found(VIEW + text)


MODEL = "class Page(BaseModel):\n    url: str\n    size: int\n\n"


@pytest.mark.parametrize("text, key, line", [
    ('@app.get("/a")\nasync def a(q: str = Query(...)):\n    await db.execute(text(f"SELECT * FROM a WHERE b = \'{q}\'"))', "sqli", 3),
    ('@app.get("/a")\nasync def a(q: Annotated[str, Query()]):\n    await db.execute(text(f"SELECT * FROM a WHERE b = \'{q}\'"))', "sqli", 3),
    ('@app.get("/a")\nasync def a(url: Union[str, None] = None):\n    return requests.get(url)', "ssrf", 3),
    (MODEL + '@app.post("/a")\nasync def a(page: Page):\n    async with httpx.AsyncClient() as client:\n        return await client.get(page.url)', "ssrf", 8),
    ('@app.post("/a")\nasync def a(file: UploadFile):\n    with open("up/" + file.filename, "wb") as f:\n        f.write(await file.read())', "traversal", 3),
    ('@app.get("/orders/{no}")\ndef a(no: int, db: Session = Depends(get_db)):\n    return db.query(Order).filter(Order.id == no).first()', "owner", 3),
    ('@app.get("/orders/{no}")\ndef a(no: int, db: Session = Depends(get_db)):\n    return db.scalar(select(Order).where(Order.id == no))', "owner", 3),
])
def test_fastapi(text, key, line):
    assert (key, line) in found(text)


@pytest.mark.parametrize("text", [
    '@app.get("/a")\nasync def a(q: str = Query(...)):\n    await db.execute(text("SELECT * FROM a WHERE b = :q"), {"q": q})',
    '@app.get("/a")\ndef a(kind: Literal["a", "b"]):\n    return FileResponse("/data/" + kind)',
    '@app.get("/a")\ndef a(url: str = Depends(checked_url)):\n    return requests.get(url)',
    MODEL + '@app.post("/a")\nasync def a(page: Page):\n    return HTMLResponse(f"<p>{page.size}</p>")',
    MODEL + '@app.post("/a")\nasync def a(page: Page):\n    return Saved(**page.model_dump())',
    '@app.post("/a")\nasync def a(file: UploadFile):\n    with open(f"up/{uuid4()}", "wb") as f:\n        f.write(await file.read())',
    '@app.get("/orders/{no}")\ndef a(no: int, me: User = Depends(current_user), db: Session = Depends(get_db)):\n    return db.query(Order).filter(Order.id == no, Order.user_id == me.id).first()',
    '@app.get("/a")\nasync def a(no: int):\n    async with httpx.AsyncClient() as client:\n        return await client.get(f"https://api.shop.example/items/{no}")',
])
def test_safe_fastapi(text):
    assert not found(text)


def test_not_every_surrogatepass_is_a_password():
    assert not found('key = hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()')


@pytest.mark.parametrize("piece", ["class A(DetailView):\n    model = Order\n", "def a(request, order_id):\n    return Order.objects.get(id=order_id)\n",
                                   "@app.get('/')\ndef a(q: Annotated[str, Query()]):\n    return q\n", "class B(BaseModel):\n    a: str\n"])
def test_large_files_are_fast(piece):
    start = time.time()
    check_code(piece * (200_000 // len(piece)), "a.py", "python")
    assert time.time() - start < 6
