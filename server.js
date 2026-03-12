const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 3000;

const JWT_SECRET = process.env.JWT_SECRET || "zenterGh2025SuperSecretKey";

function base64url(data) {
  return Buffer.from(data).toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function generateToken(userId, email) {
  const header = base64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64url(
    JSON.stringify({
      userId,
      email,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 86400,
    })
  );
  const signature = base64url(
    crypto.createHmac("sha256", JWT_SECRET).update(header + "." + payload).digest()
  );
  return header + "." + payload + "." + signature;
}

function verifyToken(token) {
  try {
    var parts = token.split(".");
    if (parts.length !== 3) return null;
    var header = parts[0];
    var payload = parts[1];
    var signature = parts[2];
    var validSig = base64url(
      crypto.createHmac("sha256", JWT_SECRET).update(header + "." + payload).digest()
    );
    if (signature !== validSig) return null;
    var data = JSON.parse(
      Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString()
    );
    if (data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch (e) {
    return null;
  }
}

var users = [];
var nextId = 1;

function findUserByEmail(email) {
  return users.find(function (u) { return u.email === email.toLowerCase().trim(); });
}

function findUserByGoogleId(googleId) {
  return users.find(function (u) { return u.googleId === googleId; });
}

function findUserById(id) {
  return users.find(function (u) { return u.id === id; });
}

function createUser(data) {
  var user = {
    id: nextId++,
    fullName: data.fullName,
    email: data.email.toLowerCase().trim(),
    phone: data.phone,
    password: data.password,
    googleId: data.googleId || null,
    profilePicture: data.profilePicture || null,
    authProvider: data.authProvider || "local",
    active: true,
    createdAt: new Date().toISOString(),
  };
  users.push(user);
  return user;
}

function userResponse(user) {
  return {
    id: user.id,
    fullName: user.fullName,
    email: user.email,
    phone: user.phone,
    profilePicture: user.profilePicture,
  };
}

app.get("/api/health.php", function (req, res) {
  res.json({ status: "ok", message: "ZenterGh API is running!", users: users.length });
});

app.get("/api/health", function (req, res) {
  res.json({ status: "ok", message: "ZenterGh API is running!", users: users.length });
});

app.post("/api/signup.php", handleSignup);
app.post("/api/signup", handleSignup);

function handleSignup(req, res) {
  var fullName = (req.body.fullName || "").trim();
  var email = (req.body.email || "").trim();
  var phone = (req.body.phone || "").trim();
  var password = req.body.password || "";

  if (!fullName) return res.status(400).json({ success: false, message: "Full name is required" });
  if (!email) return res.status(400).json({ success: false, message: "Email is required" });
  if (!phone) return res.status(400).json({ success: false, message: "Phone is required" });
  if (password.length < 6) return res.status(400).json({ success: false, message: "Password must be at least 6 characters" });

  if (findUserByEmail(email)) {
    return res.status(400).json({ success: false, message: "An account with this email already exists" });
  }

  var hashedPassword = bcrypt.hashSync(password, 10);

  var user = createUser({
    fullName: fullName,
    email: email,
    phone: phone,
    password: hashedPassword,
  });

  var token = generateToken(user.id, user.email);

  res.status(201).json({
    success: true,
    message: "Account created successfully",
    token: token,
    user: userResponse(user),
  });
}

app.post("/api/login.php", handleLogin);
app.post("/api/login", handleLogin);

function handleLogin(req, res) {
  var email = (req.body.email || "").trim();
  var password = req.body.password || "";

  if (!email) return res.status(400).json({ success: false, message: "Email is required" });
  if (!password) return res.status(400).json({ success: false, message: "Password is required" });

  var user = findUserByEmail(email);
  if (!user) return res.status(401).json({ success: false, message: "No account found with this email" });

  if (user.authProvider === "google") {
    return res.status(401).json({ success: false, message: "This account uses Google sign-in" });
  }

  if (!bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ success: false, message: "Incorrect password" });
  }

  if (!user.active) return res.status(401).json({ success: false, message: "Account deactivated" });

  var token = generateToken(user.id, user.email);

  res.json({
    success: true,
    message: "Login successful",
    token: token,
    user: userResponse(user),
  });
}

app.post("/api/google-auth.php", handleGoogleAuth);
app.post("/api/google-auth", handleGoogleAuth);

function handleGoogleAuth(req, res) {
  var googleId = (req.body.googleId || "").trim();
  var email = (req.body.email || "").trim();
  var fullName = (req.body.fullName || "").trim();
  var profilePicture = req.body.profilePicture || null;

  if (!googleId || !email || !fullName) {
    return res.status(400).json({ success: false, message: "Missing Google data" });
  }

  var user = findUserByGoogleId(googleId);
  if (user) {
    var token = generateToken(user.id, user.email);
    return res.json({ success: true, message: "Welcome back!", token: token, user: userResponse(user) });
  }

  user = findUserByEmail(email);
  if (user) {
    user.googleId = googleId;
    user.authProvider = "google";
    user.profilePicture = profilePicture;
    var token = generateToken(user.id, user.email);
    return res.json({ success: true, message: "Google account linked!", token: token, user: userResponse(user) });
  }

  var hashedPassword = bcrypt.hashSync(crypto.randomBytes(16).toString("hex"), 10);
  var newUser = createUser({
    fullName: fullName,
    email: email,
    phone: "not-set",
    password: hashedPassword,
    googleId: googleId,
    profilePicture: profilePicture,
    authProvider: "google",
  });

  var token = generateToken(newUser.id, newUser.email);
  res.status(201).json({ success: true, message: "Account created with Google!", token: token, user: userResponse(newUser) });
}

app.get("/api/me.php", handleMe);
app.get("/api/me", handleMe);

function handleMe(req, res) {
  var authHeader = req.headers.authorization || "";
  if (!authHeader) return res.status(401).json({ success: false, message: "No token provided" });

  var token = authHeader.replace("Bearer ", "");
  var decoded = verifyToken(token);
  if (!decoded) return res.status(401).json({ success: false, message: "Invalid or expired token" });

  var user = findUserById(decoded.userId);
  if (!user) return res.status(404).json({ success: false, message: "User not found" });

  res.json({ success: true, message: "User fetched", token: null, user: userResponse(user) });
}

app.listen(PORT, function () {
  console.log("ZenterGh API running on port " + PORT);
});