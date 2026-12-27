"""코드가 길어진 만큼만 오래 걸리는지 본다. 함수마다 파일 전체를 다시 읽으면 4배 긴 코드에 16배가 걸린다.

걸린 시간 자체가 아니라 두 크기의 비율을, 이 프로그램이 쓴 CPU 시간으로 재서 컴퓨터가 바빠도 흔들리지 않게 한다.
"""

import time

import pytest

from lab.code_check import check_code

ROWS = {
    "ruby": 'def show%d\n  id = params[:id]\n  User.where("id = #{id}")\n  render plain: "ok"\nend\n',
    "go": 'func h%d(w http.ResponseWriter, r *http.Request) {\n\tid := r.FormValue("id")\n\tdb.Query("SELECT * FROM t WHERE id = " + id)\n}\n',
    "php": "Route::get('/a%d/{id}', function (Request $request, $id) {\n    return DB::select(\"SELECT * FROM t WHERE id = $id\");\n});\n",
    "python": '@app.get("/a%d")\ndef f():\n    subprocess.run(["ls", request.args["v"]])\n    return "ok"\n\n',
}


def cost(lang, size):
    row = ROWS[lang]
    text = ("<?php\n" if lang == "php" else "") + "".join(row % i for i in range(size // len(row)))
    best = 99
    for _ in range(2):
        start = time.process_time()
        assert check_code(text, lang=lang).issues or lang == "python"
        best = min(best, time.process_time() - start)
    return best


@pytest.mark.parametrize("lang", ROWS)
def test_time_grows_with_length_only(lang):
    cost(lang, 2000)  # 처음 한 번은 정규식을 준비하느라 느리다
    assert cost(lang, 160_000) < 6.5 * max(cost(lang, 40_000), 0.05)
