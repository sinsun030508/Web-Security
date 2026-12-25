"""Django와 Django REST framework에서만 볼 수 있는 모양: settings.py, 자료를 통째로 보여 주는 클래스, 모든 항목을 받는 폼."""

import ast
import re

from lab.code_owner import CHECKS, MODEL

GOOD = {
    "hosts": 'ALLOWED_HOSTS = ["shop.example"]',
    "cors": 'CORS_ALLOWED_ORIGINS = ["https://shop.example"]\nCORS_ALLOW_CREDENTIALS = True',
    "deserialize": 'SESSION_SERIALIZER = "django.contrib.sessions.serializers.JSONSerializer"  # 기본값',
    "storage": 'PASSWORD_HASHERS = [\n    "django.contrib.auth.hashers.Argon2PasswordHasher",\n    "django.contrib.auth.hashers.PBKDF2PasswordHasher",\n]',
    "csrf": 'MIDDLEWARE = [\n    ...\n    "django.middleware.csrf.CsrfViewMiddleware",\n]',
    "mass": 'fields = ["name", "email"]  # 사용자가 바꿔도 되는 항목만',
    "view": "def get_queryset(self):\n    return super().get_queryset().filter(user=self.request.user)",
    "sqli": 'Order.objects.filter(name=name)\n# SQL을 직접 써야 하면\nOrder.objects.raw("SELECT * FROM orders WHERE name = %s", [name])',
    "xss": 'format_html("<b>{}</b>", name)  # 값은 따로 넘긴다',
}
PEOPLE = re.compile(r"(?:\w*[a-z_])?(?:User|Account|Member|Profile|Customer)(?:Model|Profile|Account)?")
OPEN_BASES = {"LoginRequiredMixin", "DetailView", "UpdateView", "DeleteView", "SuccessMessageMixin", "RetrieveAPIView", "UpdateAPIView", "DestroyAPIView", "RetrieveUpdateAPIView",
              "RetrieveDestroyAPIView", "RetrieveUpdateDestroyAPIView", "ModelViewSet", "ReadOnlyModelViewSet"}
LOGIN_ONLY = {"IsAuthenticated", "AllowAny", "IsAuthenticatedOrReadOnly"}


def last(node) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def words(node) -> list[str]:
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def settings(tree, out):
    """settings.py의 값. 같은 파일의 맨 바깥에 적힌 것만 본다."""
    rows = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id.isupper():
            rows[node.targets[0].id] = node
    if not {"INSTALLED_APPS", "MIDDLEWARE", "ROOT_URLCONF", "ALLOWED_HOSTS", "SESSION_SERIALIZER", "PASSWORD_HASHERS", "CORS_ALLOW_CREDENTIALS"} & set(rows):
        return

    def found(name):
        return rows[name].value if name in rows else ast.Constant(None)

    hosts = found("ALLOWED_HOSTS")
    if isinstance(hosts, (ast.List, ast.Tuple)) and "*" in words(hosts):
        out.add("hosts", rows["ALLOWED_HOSTS"].lineno, "낮음", good=GOOD["hosts"])
    for name in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"):
        if getattr(found(name), "value", None) is True and getattr(found("CORS_ALLOW_CREDENTIALS"), "value", None) is True:
            out.add("cors", rows[name].lineno, "중간", good=GOOD["cors"])
    if "PickleSerializer" in str(getattr(found("SESSION_SERIALIZER"), "value", "")):
        out.add("deserialize", rows["SESSION_SERIALIZER"].lineno, "중간", good=GOOD["deserialize"])
    hashers = found("PASSWORD_HASHERS")
    if isinstance(hashers, (ast.List, ast.Tuple)) and hashers.elts and re.search(r"\b(?:Unsalted)?(?:MD5|SHA1)PasswordHasher", ast.unparse(hashers.elts[0])):
        out.add("storage", rows["PASSWORD_HASHERS"].lineno, "중간", good=GOOD["storage"])
    layers = found("MIDDLEWARE")
    if isinstance(layers, (ast.List, ast.Tuple)) and any(w.endswith("SessionMiddleware") for w in words(layers)) and not any("csrf" in w.lower() for w in words(layers)) and not any(
            isinstance(e, ast.Starred) for e in layers.elts):
        out.add("csrf", rows["MIDDLEWARE"].lineno, "중간", good=GOOD["csrf"])


def classes(tree, out):
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        given = {}
        for row in node.body:
            if isinstance(row, ast.Assign) and len(row.targets) == 1 and isinstance(row.targets[0], ast.Name):
                given[row.targets[0].id] = row
        if node.name == "Meta" and "model" in given and "fields" in given:
            every = given["fields"].value
            if isinstance(every, ast.Constant) and every.value == "__all__" and PEOPLE.fullmatch(last(given["model"].value)):
                out.add("mass", given["fields"].lineno, "낮음", good=GOOD["mass"])
        bases = {last(b) for b in node.bases}
        if not bases or not bases <= OPEN_BASES or bases <= {"LoginRequiredMixin", "SuccessMessageMixin"} or re.search(r"Admin|Staff", node.name):
            continue
        methods = {f.name for f in node.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))}
        if methods & {"get_queryset", "get_object", "dispatch", "filter_queryset", "initial", "get_permissions", "check_object_permissions"}:
            continue
        api = any(b.endswith(("APIView", "ViewSet")) for b in bases)
        if api:  # 전체 설정에서 정했을 수 있으므로, 로그인만 확인한다고 적은 클래스만 본다
            rights = given.get("permission_classes")
            if not rights or not isinstance(rights.value, (ast.List, ast.Tuple)) or not rights.value.elts or not {last(e) for e in rights.value.elts} <= LOGIN_ONLY:
                continue
        source = given.get("queryset") or given.get("model")
        if not source:
            continue
        text = re.fullmatch(r"(?:\w+\.)*?(\w+)(?:\.objects\.all\(\)|\.objects)?", ast.unparse(source.value))
        if text and MODEL.fullmatch(text[1]) and not any(CHECKS.search(last(d) or last(getattr(d, "func", d))) for d in node.decorator_list):
            out.add("owner", source.lineno, "중간", good=GOOD["view"])


def check(tree, out):
    settings(tree, out)
    classes(tree, out)
