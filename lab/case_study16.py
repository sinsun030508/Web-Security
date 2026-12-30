"""사고 조사 연습의 열여섯 번째 사건: GraphQL 요청 하나에 로그인 번호를 500개씩 담아, 횟수 제한을 지나쳤다."""

THIEF, OWNER, EACH = "203.0.113.214", "198.51.100.88", 500

SERVER = """\
import express from "express";
import rateLimit from "express-rate-limit";
import { ApolloServer } from "@apollo/server";
import { expressMiddleware } from "@as-integrations/express5";
import { codes, orders, issueToken } from "./store.js";

const typeDefs = `
  type Query { myOrders: [Order!]! }
  type Order { id: ID! title: String! address: String! }
  type Mutation {
    sendCode(phone: String!): Boolean!
    verifyCode(phone: String!, code: String!): String
  }
`;

const resolvers = {
  Query: { myOrders: (_, __, { user }) => orders.of(user) },
  Mutation: {
    sendCode: (_, { phone }) => codes.send(phone),
    // 문자로 보낸 네 자리 번호. 10분 동안 쓸 수 있다
    verifyCode: async (_, { phone, code }) => ((await codes.current(phone)) === code ? issueToken(phone) : null),
  },
};

const server = new ApolloServer({ typeDefs, resolvers, introspection: true });
await server.start();

const app = express();
app.use(rateLimit({ windowMs: 60_000, limit: 30 }));  // 한 IP에서 1분에 30번까지
app.use("/graphql", express.json(), expressMiddleware(server));
app.listen(4000);
"""
REQUEST = """\
POST /graphql HTTP/1.1
Host: api.shop.example
User-Agent: python-httpx/0.28.1
Content-Type: application/json
Content-Length: 41093

{"query":"mutation { c3000: verifyCode(phone: \\"010-0000-1234\\", code: \\"3000\\") c3001: verifyCode(phone: \\"010-0000-1234\\", code: \\"3001\\") c3002: verifyCode(phone: \\"010-0000-1234\\", code: \\"3002\\") }"}
"""


def _log() -> str:
    app, thief = "ShopApp/2.0 (iOS 26.2)", "python-httpx/0.28.1"
    rows = [("19:40:12", "198.51.100.23", "POST /graphql", 200, 812, app), ("20:02:33", OWNER, "POST /graphql", 200, 1204, app), ("20:14:05", THIEF, "POST /graphql", 200, 4870, thief), ("20:20:30", THIEF, "POST /graphql", 200, 31, thief)]
    rows += [(f"20:20:{34 + n * 2}", THIEF, "POST /graphql", 200, 7511, thief) for n in range(12)]
    rows += [("20:20:58", THIEF, "POST /graphql", 200, 7706, thief), ("20:21:20", THIEF, "POST /graphql", 200, 2950, thief), ("20:25:41", "192.0.2.200", "GET /.env", 404, 162, "Mozilla/5.0 zgrab/0.x"), ("20:31:09", "198.51.100.61", "POST /graphql", 200, 640, app)]
    return "".join(f'{ip} - - [03/Mar/2027:{at} +0900] "{asked} HTTP/1.1" {status} {size} "-" "{agent}"\n' for at, ip, asked, status, size, agent in rows)


ACCESS = _log()
OPEN_LINE = SERVER[:SERVER.index("introspection: true")].count("\n") + 1
CLUES = [
    ("단서 1. 앱이 부르는 서버의 코드", "전화번호로 로그인합니다. 문자로 온 네 자리 번호를 `verifyCode`로 보내 맞으면 토큰을 받습니다. 횟수 제한은 걸어 두었습니다.", SERVER, "code_checker"),
    ("단서 2. 남아 있던 요청 하나", f"오류를 살피려고 저장해 둔 요청 가운데 하나입니다. 길어서 앞의 세 개만 남겼습니다. 원래는 `c3000`부터 `c{3000 + EACH - 1}`까지 이어집니다. 다른 요청들도 번호만 다르고 모양이 같습니다.", REQUEST, "request_tool"),
    ("단서 3. 접속 기록", f"3월 3일 저녁의 기록입니다. 피해를 본 회원의 휴대전화는 `{OWNER}`입니다. GraphQL은 맞든 틀리든 늘 200을 돌려주므로, 응답의 크기를 보세요. 틀린 번호는 `null`, 맞은 번호는 긴 토큰으로 답합니다.", ACCESS, "log_checker"),
]
QUESTIONS = [
    ("범인이 `verifyCode`라는 기능의 이름을 쉽게 알 수 있게 한 설정의 이름은?", ["introspection", "introspection: true"], "도구로 단서 1을 열어 보세요.", f"{OPEN_LINE}행입니다. 8시 14분의 요청은 응답이 유난히 큰데, 기능의 목록을 통째로 받아 간 것으로 보입니다."),
    ("한 IP가 1분에 보낼 수 있는 요청은 몇 번인가요?", ["30", "30번"], "단서 1의 `rateLimit`를 보세요.", "요청의 수를 셉니다. 요청 안에 무엇이 몇 개 들어 있는지는 세지 않습니다."),
    ("요청 하나에 번호를 몇 개씩 담았나요?", [str(EACH), f"{EACH}개"], "단서 2의 설명에 있는 처음과 끝 이름으로 세어 보세요.", "GraphQL은 `c3000:`처럼 별명(alias)을 붙이면 같은 기능을 한 요청에서 여러 번 부를 수 있습니다."),
    ("제한을 지키면서 1분 동안 시험할 수 있는 번호는 몇 개인가요?", [str(EACH * 30), f"{EACH * 30:,}", f"{EACH * 30}개"], "앞의 두 답을 곱하세요.", "네 자리 번호는 모두 10,000개뿐입니다. 1분이면 다 해 볼 수 있습니다."),
    ("맞는 번호가 들어 있던 요청의 시각은? (시:분:초)", ["20:20:58"], "단서 3에서 같은 크기가 이어지다가 처음으로 커진 줄입니다.", "열세 번째 묶음에서 맞았습니다. 앞의 열두 번은 크기가 모두 같습니다."),
    ("번호를 보내기 시작해서 맞힐 때까지 몇 초 걸렸나요?", ["24", "24초"], "크기가 7511인 첫 줄부터 앞 문제의 줄까지입니다.", "횟수 제한에는 한 번도 걸리지 않았습니다."),
    ("로그인 문자를 보내게 한 요청의 시각은? (시:분:초)", ["20:20:30"], "번호를 보내기 바로 앞, 응답이 아주 짧은 줄입니다.", "회원은 부르지 않은 로그인 문자를 받았습니다. 이런 문자는 누군가 시도하고 있다는 신호입니다."),
]
STORY = [("20:14:05", "범인이 서버가 알려 주는 기능의 목록을 받아 `verifyCode`를 찾습니다."), ("20:20:30", "피해자의 번호로 로그인 문자를 보내게 합니다."), ("20:20:34~20:20:56", "요청마다 번호 500개를 담아 열두 번 보냅니다. 모두 틀립니다."),
         ("20:20:58", "열세 번째 요청에서 맞는 번호가 나와 토큰을 받습니다."), ("20:21:20", "피해자의 주문 목록에서 이름과 주소를 봅니다.")]
TODO = ["틀린 횟수를 요청이 아니라 전화번호마다 셉니다. 다섯 번 틀리면 그 번호를 버리고 새로 보내게 합니다.", "번호를 여섯 자리로 늘리고 쓸 수 있는 시간을 3분쯤으로 줄입니다.", "한 요청에 담을 수 있는 별명의 수와 질의의 비용에 한도를 둡니다.",
        "`verifyCode`는 한 요청에 한 번만 부를 수 있게 합니다.", "실제 서버에서는 `introspection`을 끕니다. 숨기는 것만으로 막히지는 않습니다.", "그날 받은 토큰을 모두 끊고, 응답의 크기가 7511인 요청을 찾아 다른 피해자가 있는지 봅니다.",
        "부르지 않은 로그인 문자를 받으면 알려 달라고 문자에 적습니다."]
