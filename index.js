const express = require("express");
const cookieSession = require("cookie-session");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();
const port = process.env.PORT || 3000;
const hash = (s) => crypto.createHash("sha256").update(String(s)).digest();
const same = (a, b) => crypto.timingSafeEqual(hash(a), hash(b));
const page = (body) =>
  `<meta name="viewport" content="width=device-width, initial-scale=1">${body}`;

app.set("trust proxy", 1);
app.use(express.urlencoded({ extended: false }));
app.use(cookieSession({
  name: "session",
  keys: [process.env.SESSION_SECRET],
  maxAge: 24 * 60 * 60 * 1000,
  httpOnly: true,
  secure: true,
  sameSite: "lax",
}));

app.get("/login", (req, res) => {
  res.send(page(`<h1>Log in</h1>
    <form method="post" action="/login">
      <p><input name="username" placeholder="Username" required></p>
      <p><input name="password" type="password" placeholder="Password" required></p>
      <button>Log in</button>
    </form>`));
});

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 });

app.post("/login", limiter, (req, res) => {
  const { APP_USER, APP_PASSWORD } = process.env;
  const { username = "", password = "" } = req.body || {};
  if (APP_USER && APP_PASSWORD &&
      same(username, APP_USER) && same(password, APP_PASSWORD)) {
    req.session.loggedIn = true;
    return res.redirect("/");
  }
  res.status(401).send(page('<p>Wrong login.</p><a href="/login">Try again</a>'));
});

// Everything below this requires a login
app.use((req, res, next) => {
  if (req.session.loggedIn) return next();
  res.redirect("/login");
});

app.post("/logout", (req, res) => {
  req.session = null;
  res.redirect("/login");
});

app.get("/", (req, res) => res.sendFile(path.join(__dirname, "app.html")));

app.listen(port, "0.0.0.0", () => console.log(`Running on port ${port}`));
