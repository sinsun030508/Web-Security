"""주소를 적은 파일과 값을 바꾸는 파일이 나뉘어 있어도 따라간다. 공개 프로젝트 60여 개로 확인했다."""

import pytest
from test_pcap_auto import client, send  # noqa: F401

from lab.code_routes import SAMPLE, find_routes, main
from lab.code_routes_change import find_changes


def found(*texts):
    return [(c.route.path, c.file, c.line, c.through) for c in find_changes(find_routes(texts).routes, texts)]


JS_ROUTES = "const express = require('express');\nconst router = express.Router();\nconst item = require('./itemController');\nrouter.get('/items/:id/delete', login, item.remove);\nrouter.get('/items', item.list);\nmodule.exports = router;\n"
JS_BODY = "exports.list = async (req, res) => {\n  res.json(await Item.find());\n};\nexports.remove = async (req, res) => {\n  await Item.deleteOne({ _id: req.params.id });\n  res.redirect('/');\n};\n"
PHP_ROUTES = "<?php\nRoute::get('/posts/{id}/delete', [PostController::class, 'drop'])->middleware('auth');\nRoute::get('/posts', [PostController::class, 'index']);\n"
PHP_BODY = "<?php\nclass PostController extends Controller {\n  public function index() { return view('x'); }\n  public function drop($id) {\n    $post = Post::findOrFail($id);\n    $post->delete();\n    return back();\n  }\n}\n"
JAVA = '@Controller\n@RequestMapping("/items")\npublic class ItemController {\n    @GetMapping("/{id}/hide")\n    public String hide(@PathVariable Long id) {\n        itemStore.updateHidden(id);\n        return "redirect:/";\n    }\n}\n'
JAVA_STORE = 'public class ItemStoreImpl {\n    public void updateHidden(Long id) {\n        db.update("UPDATE items SET hidden = 1 WHERE id = ?", id);\n    }\n}\n'
URLS, VIEWS = 'urlpatterns = [path("box/<int:n>/remove/", views.remove)]\n', 'def remove(request, n):\n    drop_box(n)\n    return redirect("/")\n\n\ndef drop_box(n):\n    cursor.execute("DELETE FROM boxes WHERE id = %s", [n])\n'


def test_follows_into_other_files():
    assert found(("routes.js", JS_ROUTES), ("itemController.js", JS_BODY)) == [("/items/:id/delete", "itemController.js", 5, [])]
    assert found(("routes/web.php", PHP_ROUTES), ("app/PostController.php", PHP_BODY)) == [("/posts/{id}/delete", "app/PostController.php", 6, [])]
    assert found(("ItemController.java", JAVA), ("ItemStoreImpl.java", JAVA_STORE)) == [("/items/{id}/hide", "ItemStoreImpl.java", 3, ["updateHidden"])]
    assert found(("shop/urls.py", URLS), ("shop/views.py", VIEWS)) == [("/box/<int:n>/remove/", "shop/views.py", 7, ["drop_box"])]


@pytest.mark.parametrize("texts", [
    [("routes.js", JS_ROUTES.replace("router.get('/items/:id", "router.post('/items/:id")), ("itemController.js", JS_BODY)],
    [("routes/web.php", PHP_ROUTES.replace("Route::get('/posts/{id}", "Route::delete('/posts/{id}")), ("app/PostController.php", PHP_BODY)],
    [("ItemController.java", JAVA), ("AStoreImpl.java", JAVA_STORE.replace("ItemStoreImpl", "AItemStoreImpl")), ("BStoreImpl.java", JAVA_STORE.replace("ItemStoreImpl", "BItemStoreImpl"))],
    [("shop/urls.py", URLS), ("shop/views.py", VIEWS.replace("    drop_box(n)", "    if request.method == 'POST':\n        drop_box(n)"))],
    [("routes/web.php", PHP_ROUTES)],
])
def test_stays_quiet(texts):
    assert not found(*texts)


def test_cleaning_up_while_showing_is_not_a_change():
    code = '@Controller\nclass CartController {\n    @GetMapping("/cart")\n    public String show() {\n        cartService.deleteById(old);\n        return "cart";\n    }\n}\n'
    assert not found(("CartController.java", code)) and found(("CartController.java", code.replace('"/cart"', '"/cart/delete"')))


def test_screen_and_command(client, tmp_path, capsys):  # noqa: F811
    page = send(client, "/code/routes", sample="1").text
    assert "값을 바꾸는 GET 주소" in page and "DELETE FROM cart_items" in page
    (tmp_path / "a.py").write_text(SAMPLE, encoding="utf-8")
    assert main([str(tmp_path)]) == 0 and "[값을 바꾸는 GET] GET /shop/cart/clear" in capsys.readouterr().out


def test_odd_text_is_quick():
    for name, piece in (("a.js", "app.get('/delete',remove);function remove(){"), ("a.java", '@Controller class A{ @GetMapping("/delete") String a(){ aService.b('), ("a.php", "Route::get('/delete',[A::class,'b']);function b(){"), ("a.py", '@app.get("/delete")\ndef remove(): remove()\n')):
        found((name, piece * (60_000 // len(piece))))
