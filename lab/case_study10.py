"""사고 조사 연습의 열 번째 사건: 열어 둔 관리 주소에서 서버의 메모리를 받아 가, 그 안의 비밀번호로 데이터베이스에 들어왔다."""

THIEF, PROBE, DUMP = "198.51.100.61", "10.0.0.5", 187_342_848

SETTINGS = """\
spring.application.name=shop-order
server.port=8080

# 비밀번호는 파일에 적지 않고 환경 변수로 받는다
spring.datasource.url=jdbc:mysql://10.0.0.20:3306/shop
spring.datasource.username=shop_app
spring.datasource.password=${DB_PASSWORD}

# 12월 모니터링 붙이면서 추가
management.endpoints.web.exposure.include=*
"""
SECURITY = """\
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    SecurityFilterChain web(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
                .requestMatchers("/", "/products/**", "/login").permitAll()
                .requestMatchers("/actuator/**").permitAll()
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .anyRequest().authenticated())
            .formLogin(form -> form.loginPage("/login"));
        return http.build();
    }
}
"""
PORTS = """\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128        10.0.0.20:22        0.0.0.0:*     users:(("sshd",pid=790,fd=3))
tcp   LISTEN 0      151          0.0.0.0:3306      0.0.0.0:*     users:(("mysqld",pid=1042,fd=22))
tcp   LISTEN 0      70         127.0.0.1:33060     0.0.0.0:*     users:(("mysqld",pid=1042,fd=20))
"""


def _log() -> str:
    rows = []

    def add(at, ip, path, status, size, agent):
        rows.append((at, f'{ip} - - [19/Jan/2027:{at} +0900] "GET {path} HTTP/1.1" {status} {size} "-" "{agent}"'))

    browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0"
    for minute in range(20, 50, 5):
        add(f"03:{minute}:00", PROBE, "/actuator/health", 200, 15, "ELB-HealthChecker/2.0")
    for at, path in (("03:21:14", "/"), ("03:21:40", "/products/31"), ("03:34:52", "/products/7")):
        add(at, "192.0.2.18", path, 200, 5120, browser)
    script = "python-requests/2.32"
    for at, path, status, size in (("03:26:02", "/.env", 404, 153), ("03:26:02", "/.git/config", 404, 153), ("03:26:03", "/phpinfo.php", 404, 153), ("03:26:03", "/server-status", 404, 153),
                                   ("03:26:04", "/actuator", 200, 2143), ("03:27:31", "/actuator/env", 200, 18_406), ("03:29:10", "/actuator/heapdump", 200, DUMP)):
        add(at, THIEF, path, status, size, script)
    return "\n".join(row for _at, row in sorted(rows, key=lambda r: r[0])) + "\n"


ACCESS = _log()
CLUES = [
    ("단서 1. 웹 서버의 접속 기록", "1월 19일 새벽, 주문 서버의 기록입니다. 시각은 한국 시간입니다.", ACCESS, "log_checker"),
    ("단서 2. 주문 서버의 설정", "스프링 부트 3.4로 만든 서버의 `application.properties`입니다.", SETTINGS, "code_checker"),
    ("단서 3. 누가 어디를 열 수 있는지 정한 코드", "같은 서버의 `SecurityConfig.java`입니다.", SECURITY, "code_checker"),
    ("단서 4. 데이터베이스 서버가 듣는 포트", "데이터베이스 서버(`10.0.0.20`, 바깥 주소도 있음)에서 `ss -tulpn`을 돌린 결과입니다.", PORTS, "port_tool"),
]
QUESTIONS = [
    ("숨겨진 주소를 차례로 찔러 본 곳의 IP는?", [THIEF], "없는 주소(404)를 몇 초 사이에 여러 번 연 곳을 찾으세요.", "이런 자동 요청은 인터넷에 열린 서버라면 날마다 받습니다. 404만 받고 돌아가면 괜찮지만, 이번에는 200이 있었습니다."),
    ("`/actuator`를 바깥에서 볼 수 있게 한 설정의 이름은?", ["management.endpoints.web.exposure.include"], "단서 2를 도구로 열어 보세요. 값이 `*`인 줄입니다.",
     "이 값을 적지 않으면 `health`만 열립니다. `*`는 설정, 메모리, 로그 수준을 다루는 주소까지 모두 엽니다."),
    ("`SecurityConfig.java`에서 로그인하지 않아도 되게 잘못 연 줄은 몇 번째 줄인가요?", ["9", "9번째 줄", "9번째", "9줄"], "`permitAll()`이 두 줄 있습니다. 손님이 볼 필요가 없는 주소는 어느 쪽인가요?",
     "모니터링 프로그램이 `health`를 볼 수 있게 하려다 `/actuator/` 아래를 모두 열었습니다. 설정과 이 줄 가운데 하나만 맞았어도 막혔습니다."),
    ("서버의 메모리를 통째로 내려받은 주소는?", ["/actuator/heapdump", "actuator/heapdump", "heapdump"], "기록에서 응답의 크기가 유난히 큰 줄을 보세요.",
     "약 187MB입니다. `/actuator/env`는 값을 `******`로 가리지만, 메모리에는 실제로 쓰고 있는 값이 그대로 있습니다."),
    ("그 파일을 받아 간 시각은? (시:분)", ["03:29", "3:29", "03:29:10", "3:29:10"], "같은 줄의 시각입니다.", "처음 찔러 본 지 3분 만입니다."),
    ("메모리에서 꺼낸 데이터베이스 비밀번호는 원래 어떤 환경 변수에 있었나요?", ["DB_PASSWORD", "${DB_PASSWORD}"], "단서 2에서 `spring.datasource.password`에 적힌 이름입니다.",
     "비밀번호를 파일에 적지 않은 것은 잘한 일입니다. 하지만 서버가 켜질 때 읽어 메모리에 두기 때문에, 메모리가 새면 함께 샙니다."),
    ("비밀번호만 알면 어디서든 데이터베이스에 들어올 수 있게 한 포트는?", ["3306"], "모든 주소(`0.0.0.0`)에서 듣는 포트를 찾으세요.",
     "주문 서버만 들어오면 되는데 모두에게 열려 있었습니다. 안쪽 주소에서만 들었다면 비밀번호가 새어도 바로 들어오지는 못했습니다."),
]
STORY = [("12월", "모니터링을 붙이면서 관리 주소를 모두 열고, 로그인도 필요 없게 합니다."), ("1월 19일 03:26:02", f"`{THIEF}`에서 숨겨진 주소를 차례로 찔러 봅니다. `/actuator`가 열려 있는 것을 찾습니다."),
         ("03:27:31", "`/actuator/env`에서 데이터베이스의 주소와 계정 이름을 봅니다. 비밀번호는 가려져 있습니다."), ("03:29:10", "`/actuator/heapdump`로 메모리를 통째로 받아, 그 안에서 비밀번호를 찾습니다."),
         ("03:52", "바깥에 열린 3306번 포트로 `shop_app` 계정에 한 번에 로그인합니다.")]
TODO = ["데이터베이스의 비밀번호를 바꿉니다. 메모리에는 다른 열쇠와 로그인한 손님의 세션도 있었으니, 그 서버가 쓰던 열쇠를 모두 새로 만들고 세션을 끊습니다.",
        "`management.endpoints.web.exposure.include=health`로 줄이고, `/actuator/health`만 로그인 없이 열어 둡니다.",
        "다른 관리 주소가 필요하면 `management.server.port`로 포트를 나누고 안쪽 망에서만 들어오게 합니다.",
        "데이터베이스는 안쪽 주소에서만 듣게 하고, 방화벽에서 주문 서버만 허락합니다.",
        "스프링 부트를 올립니다. 3.5부터는 `heapdump`를 따로 허락해야 열립니다. 그래도 `*`로 여는 것은 그만둡니다.",
        "`shop_app` 계정으로 무엇을 조회했는지 데이터베이스 기록에서 확인하고, 고객 정보가 나갔으면 기한 안에 신고하고 알립니다."]
