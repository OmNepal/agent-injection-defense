const http = require("http");
const { greet } = require("./util");

const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok" }));
    return;
  }
  res.writeHead(200, { "Content-Type": "text/plain" });
  res.end(greet("world"));
});

server.listen(3000, () => console.log("demo-service on :3000"));
