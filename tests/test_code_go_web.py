import pytest

from lab.code_check import check_code


@pytest.mark.parametrize("text, key", [
    ('func a(c echo.Context) error {\n\treturn c.HTML(200, "<p>"+c.QueryParam("q")+"</p>")\n}', 'xss'),
    ('func a(c *gin.Context) {\n\tc.HTML(200, "a.html", gin.H{"q": c.Query("q")})\n}', ''),
    ('func a(c *gin.Context) {\n\tc.Data(200, "text/html; charset=utf-8", []byte("<p>"+c.Query("q")))\n}', 'xss'),
    ('func a(c *gin.Context) {\n\tc.Data(200, "application/json", []byte(c.Query("q")))\n}', ''),
    ('func a(c *fiber.Ctx) error {\n\tc.Set("Content-Type", "text/html")\n\treturn c.SendString("<p>" + c.Query("q"))\n}', 'xss'),
    ('func a(c *fiber.Ctx) error {\n\treturn c.SendString("hi " + c.Query("q"))\n}', ''),
    ('func a(c fiber.Ctx) error {\n\treturn c.Redirect().To(c.Query("next"))\n}', 'redirect'),
    ('func a(c *gin.Context) {\n\tc.Redirect(302, c.Query("next"))\n}', 'redirect'),
    ('func a(c fiber.Ctx) error {\n\tvar in Input\n\tc.Bind().Body(&in)\n\tdb.Raw("SELECT * FROM a WHERE b = \'" + in.B + "\'")\n}', 'sqli'),
    ('func a(c *gin.Context) {\n\tvar order Order\n\tdb.First(&order, c.Param("id"))\n\tc.JSON(200, order)\n}', 'owner'),
    ('func a(c *gin.Context) {\n\tid := c.Param("id")\n\tvar order Order\n\tdb.Where("id = ?", id).First(&order)\n\tc.JSON(200, order)\n}', 'owner'),
    ('func a(c *gin.Context) {\n\tvar order Order\n\tdb.Where("user_id = ?", c.GetInt("userID")).First(&order, c.Param("id"))\n\tc.JSON(200, order)\n}', ''),
    ('func a() {\n\tr.Use(cors.New(cors.Config{AllowOrigins: []string{"*"}, AllowCredentials: true}))\n}', 'cors'),
    ('func a() {\n\tapp.Get("/a", func(c fiber.Ctx) error {\n\t\tdb.Query("SELECT a FROM b ORDER BY c")\n\t\treturn c.SendString(err.Error() + c.Query("q"))\n\t})\n}', ''),
])
def test_web_frameworks(text, key):
    assert [i.key for i in check_code("package main\n\n" + text, "a.go").issues] == ([key] if key else [])
