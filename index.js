const express = require("express");
const app = express();
const crypto = require("crypto");
const hash = (s) => crypto.createHash("sha256").update(s).digest();

app.use((req, res, next) => {
  const { APP_USER, APP_PASSWORD } = process.env;
  const [type, data = ""] = (req.headers.authorization || "").split(" ");
  const given = Buffer.from(data, "base64").toString();

  if (APP_USER && APP_PASSWORD && type === "Basic" &&
      crypto.timingSafeEqual(hash(given), hash(`${APP_USER}:${APP_PASSWORD}`))) {
    return next();
  }
  res.set("WWW-Authenticate", 'Basic realm="My app"');
  res.status(401).send("Login required");
});app.get("/", (req, res) => {
  res.send("Sup");
});

const port = process.env.PORT || 3000;
app.listen(port, "0.0.0.0", () => {
  console.log("Server running on port " + port);
});
