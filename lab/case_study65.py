"""사고 조사 연습의 예순다섯 번째 사건: 읽기만 하는 계정이 할인 쿠폰을 고쳤다. 계정에 준 권한은 정말 읽기뿐이었다."""

REPORT = """\
2028-06-02 09:20  쇼핑몰 운영팀
  "어젯밤에 90% 할인 쿠폰으로 주문이 412건 들어왔습니다. 그 쿠폰은 5%짜리로 만들었어요.
   관리 화면에서 누가 바꾼 기록은 없습니다."

데이터베이스 담당자
  "쿠폰을 바꾼 것은 dashboard 계정이라고 나옵니다. 말이 안 돼요. 매출 화면에서 쓰는 읽기 전용 계정입니다.
   제가 준 권한은 아래 두 줄이 전부입니다. 다른 권한은 준 적이 없습니다."

      GRANT SELECT ON orders TO dashboard;
      GRANT SELECT ON daily_sales TO dashboard;
"""
LOG = """\
# 데이터베이스의 기록 (log_statement = mod, 시각은 한국 시각)
2028-05-29 14:02:51 KST [2210] deploy@shop 10.0.2.10 LOG:  statement: ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO PUBLIC;
2028-05-30 10:15:07 KST [2904] deploy@shop 10.0.2.10 LOG:  statement: CREATE TABLE coupons (code text PRIMARY KEY, percent int NOT NULL, ends date);
2028-05-30 10:16:22 KST [2907] shop_app@shop 10.0.2.20 LOG:  execute <unnamed>: INSERT INTO coupons VALUES ($1, $2, $3)
2028-06-01 23:31:40 KST [7713] dashboard@shop 10.0.2.31 ERROR:  permission denied for table orders
2028-06-01 23:31:40 KST [7713] dashboard@shop 10.0.2.31 STATEMENT:  UPDATE orders SET price = 100 WHERE id = 90211
2028-06-01 23:33:05 KST [7713] dashboard@shop 10.0.2.31 ERROR:  permission denied for table members
2028-06-01 23:33:05 KST [7713] dashboard@shop 10.0.2.31 STATEMENT:  SELECT * FROM members LIMIT 5
2028-06-01 23:36:18 KST [7713] dashboard@shop 10.0.2.31 LOG:  statement: UPDATE coupons SET percent = 90 WHERE code = 'JUNE5'
"""
WHY = """\
배포 담당자의 메모
  2028-05-29  새 기능을 시험하는데 shop_app이 새 표를 못 읽는다고 오류가 난다.
              검색해서 나온 한 줄을 넣으니 된다. 6월 1일 배포 뒤에 되돌리기로 함.
  2028-06-01  배포 끝.

매출 화면 (metrics.shop.example, 10.0.2.31)
  직원이 SQL을 직접 적어 표를 그리는 프로그램. dashboard 계정으로 접속한다.
  6월 1일 23:29에 yoon 계정으로 로그인. 보낸 곳 203.0.113.142 (회사 바깥).
  yoon은 4월 30일에 퇴사했다. 메일 계정은 그날 지웠고, 이 프로그램의 계정은 남아 있었다.
"""
GRANTS = """\
          List of relations
 Schema |    Name     | Type  | Owner  
--------+-------------+-------+--------
 public | coupons     | table | deploy
 public | daily_sales | table | deploy
 public | members     | table | deploy
 public | orders      | table | deploy
(4 rows)

                                  Access privileges
 Schema |    Name     | Type  |   Access privileges   | Column privileges | Policies 
--------+-------------+-------+-----------------------+-------------------+----------
 public | coupons     | table | =arwdDxt/deploy      +|                   | 
        |             |       | deploy=arwdDxt/deploy |                   | 
 public | daily_sales | table | deploy=arwdDxt/deploy+|                   | 
        |             |       | dashboard=r/deploy    |                   | 
 public | members     | table | deploy=arwdDxt/deploy+|                   | 
        |             |       | shop_app=arw/deploy   |                   | 
 public | orders      | table | deploy=arwdDxt/deploy+|                   | 
        |             |       | shop_app=arw/deploy  +|                   | 
        |             |       | dashboard=r/deploy    |                   | 
(4 rows)

          Default access privileges
 Owner  | Schema | Type  | Access privileges 
--------+--------+-------+-------------------
 deploy | public | table | =arwdDxt/deploy
(1 row)
"""
CLUES = [
    ("단서 1. 두 사람의 말", "운영팀과 데이터베이스 담당자에게 들은 것입니다.", REPORT, ""),
    ("단서 2. 데이터베이스의 기록", "표를 바꾸는 명령과 거절한 명령만 남깁니다. `계정@데이터베이스` 뒤가 접속한 컴퓨터입니다.", LOG, ""),
    ("단서 3. 배포 담당자의 메모와 매출 화면", "5월 말에 있었던 일과, dashboard 계정을 쓰는 프로그램입니다.", WHY, ""),
    ("단서 4. 지금의 권한", "psql의 `\\dt`, `\\dp`, `\\ddp`로 받은 결과입니다. `a`는 넣기, `r`은 읽기, `w`는 고치기, `d`는 지우기입니다.", GRANTS, "dbgrant_tool"),
]
QUESTIONS = [
    ("쿠폰의 할인율을 바꾼 것은 언제인가요? (월-일 시:분)", ["06-01 23:36", "6-1 23:36", "6월 1일 23:36", "6월 1일 23시 36분", "2028-06-01 23:36"], "단서 2에서 coupons를 고친 줄을 찾으세요.", "관리 화면을 거치지 않고 데이터베이스에서 바로 고쳤습니다. 그래서 관리 화면에는 기록이 없습니다."),
    ("그 전에 같은 계정으로 고치려다 거절당한 표의 이름은?", ["orders"], "단서 2에서 `permission denied`와 그다음 줄의 UPDATE를 보세요.", "담당자의 말이 맞습니다. orders에는 정말 읽기만 있었습니다. 공격자는 고칠 수 있는 표를 찾을 때까지 하나씩 넣어 보았습니다."),
    ("단서 4에서 coupons에만 있는 줄이 있습니다. 이름이 비어 있는 `=arwdDxt`는 누구에게 준 권한인가요?", ["PUBLIC", "모두", "모든 계정", "모든 사람", "전체"], "`=` 앞이 비어 있을 때의 뜻을 떠올려 보세요. 도구로 열어도 나옵니다.", "PUBLIC은 역할의 이름이 아니라 '모두'입니다. `GRANT ... TO dashboard`를 아무리 찾아도 나오지 않는 까닭입니다."),
    ("coupons만 그렇게 된 것은 5월 며칠에 실행한 명령 때문인가요? (월-일)", ["05-29", "5-29", "5월 29일", "2028-05-29"], "coupons를 만든 날이 아니라, 그 전에 '앞으로 만들 표'의 권한을 바꾼 줄을 찾으세요.", "`ALTER DEFAULT PRIVILEGES`는 이미 있는 표는 그대로 두고, 그 뒤에 만드는 표에만 걸립니다. 그래서 옛 표 세 개는 멀쩡했고, 아무도 이상한 것을 보지 못했습니다."),
    ("dashboard 계정으로 들어온 사람은 매출 화면에 누구의 계정으로 로그인했나요?", ["yoon"], "단서 3의 매출 화면을 보세요.", "한 달 전에 퇴사한 직원의 계정입니다. 메일 계정은 지웠지만 이 프로그램은 자기만의 계정 목록이 있었습니다."),
    ("지금 coupons의 권한만 고치면 다음에 만드는 표는 어떻게 되나요? 단서 4의 세 번째 표에서, 앞으로 만들 표에 붙을 권한을 그대로 적으세요.", ["=arwdDxt/deploy", "=arwdDxt"], "`Default access privileges` 표를 보세요.", "배포가 끝나면 되돌리기로 했지만 그대로 남아 있습니다. 표를 고치는 것과 처음 권한을 고치는 것은 따로 해야 합니다."),
]
STORY = [("4월 30일", "yoon이 퇴사하지만 매출 화면의 계정은 남습니다."), ("5월 29일 14:02", "배포 담당자가 앞으로 만들 표를 모두에게 엽니다."), ("5월 30일 10:15", "coupons 표가 모두에게 열린 채로 만들어집니다."), ("6월 1일 23:29", "누군가 yoon의 계정으로 매출 화면에 들어옵니다."),
         ("23:31", "주문의 값을 고치려다 거절당합니다."), ("23:36", "쿠폰을 90% 할인으로 바꿉니다."), ("6월 2일 09:20", "운영팀이 주문 412건을 보고 알립니다.")]
TODO = ["매출 화면에서 yoon의 계정을 지우고, 열려 있는 로그인을 모두 끊습니다. dashboard의 비밀번호도 바꿉니다.", "`REVOKE ALL ON coupons FROM PUBLIC`으로 거두고, shop_app에 필요한 권한을 줍니다. 먼저 주면 앱이 멈추지 않습니다.", "`ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC`을 deploy로 실행합니다. 5월 29일 뒤에 만든 표가 더 있는지 봅니다.",
        "yoon이 이 화면에서 읽은 것이 있는지 봅니다. 읽는 명령은 데이터베이스의 기록에 남지 않으니 매출 화면의 기록을 찾습니다.", "읽기 전용 계정에는 `default_transaction_read_only`를 켜 두되, 접속한 사람이 끌 수 있으므로 권한 대신 쓰지는 않습니다.", "퇴사할 때 지울 계정의 목록에, 자기만의 계정을 두는 프로그램을 모두 적습니다."]
