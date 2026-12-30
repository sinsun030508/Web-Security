"""압축 안의 이름으로 저장할 자리를 만드는 코드 찾기"""

import pytest

from lab.code_check import check_code

PY = "def put(file):\n    with zipfile.ZipFile(file) as box:\n        for {loop}:\n            spot = {spot}\n{check}            with open(spot, 'wb') as out:\n                out.write(box.read(name))\n"


def found(code, lang):
    return [i.line for i in check_code(code, lang=lang).issues if i.key == "zipslip"]


@pytest.mark.parametrize("loop, spot, check, lines", [
    ("name in box.namelist()", "os.path.join(ROOT, name)", "", [4]), ("i in box.infolist()", "os.path.join(ROOT, i.filename)", "", [4]), ("name in box.namelist()", "ROOT / name", "", [4]), ("name in box.namelist()", "f'{ROOT}/{name}'", "", [4]),
    ("name in box.namelist()", "os.path.join(ROOT, os.path.basename(name))", "", []), ("name in box.namelist()", "os.path.join(ROOT, name)", "            if '..' in name: continue\n", []), ("name in box.namelist()", "os.path.realpath(os.path.join(ROOT, name))", "", []),
    ("name in box.namelist()", "(ROOT / name).resolve()", "", []), ("name in names", "os.path.join(ROOT, name)", "", []), ("name in box.namelist()", "secrets.token_hex()", "", []),
])
def test_python(loop, spot, check, lines):
    assert found(PY.format(loop=loop, spot=spot, check=check), "python") == lines


@pytest.mark.parametrize("lang, bad, good", [
    ("js", "for (const entry of zip.getEntries()) {\n  fs.writeFileSync(path.join(folder, entry.entryName), entry.getData());\n}", "for (const entry of zip.getEntries()) {\n  const spot = path.resolve(folder, entry.entryName);\n  if (!spot.startsWith(folder + path.sep)) throw new Error();\n  fs.writeFileSync(spot, entry.getData());\n}"),
    ("java", "while ((entry = zip.getNextEntry()) != null) {\n    File spot = new File(folder, entry.getName());\n    Files.copy(zip, spot.toPath());\n}", "while ((entry = zip.getNextEntry()) != null) {\n    Path spot = folder.resolve(entry.getName()).normalize();\n    if (!spot.startsWith(folder)) throw new IOException();\n    Files.copy(zip, spot);\n}"),
    ("kotlin", "zip.entries().forEach { entry ->\n    File(folder, entry.name).outputStream().use { zip.getInputStream(entry).copyTo(it) }\n}", "zip.entries().forEach { entry ->\n    val spot = File(folder, entry.name).canonicalFile\n    spot.outputStream().use { zip.getInputStream(entry).copyTo(it) }\n}"),
    ("cs", "foreach (var entry in zip.Entries) {\n    entry.ExtractToFile(Path.Combine(folder, entry.FullName));\n}", "foreach (var entry in zip.Entries) {\n    var spot = Path.GetFullPath(Path.Combine(folder, entry.FullName));\n    if (!spot.StartsWith(folder)) throw new IOException();\n    entry.ExtractToFile(spot);\n}"),
    ("php", "<?php\nfile_put_contents($folder . '/' . $zip->getNameIndex($i), $zip->getFromIndex($i));", "<?php\n$zip->extractTo($folder);"),
])
def test_other_languages(lang, bad, good):
    assert found(bad, lang) == [2] and not found(good, lang)


def test_reading_only_is_left_alone():
    assert not found("for name in box.namelist():\n    print(os.path.join('x', name))\n", "python")
