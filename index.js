require("dotenv").config({ path: ".env.local" });
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { MongoClient, ServerApiVersion } = require("mongodb");

const app = express();

app.use(cors());
app.use(express.json());
const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

const verifyToken = (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    console.log(authHeader);

    if (!authHeader) {
      return res.status(401).json({ message: "Unauthorized access" });
    }

    const token = authHeader.split(" ")[1];

    if (!token) {
      return res.status(401).json({ message: "Unauthorized access" });
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    req.user = decoded;
    next();
  } catch (err) {
    console.error(err);
    res.status(403).json({ message: "Forbidden: Invalid token" });
  }
};

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    await client.connect();
    // Send a ping to confirm a successful connection

    const database = client.db("Authusers");
    const usersCollection = database.collection("users");


    app.post("/register", async (req, res) => {
      const { name, email, password } = req.body;

      const isExist = await usersCollection.findOne({ email });

      if (isExist) {
        return res.status(300).send({ message: "User already exists" });
      }

      const result = await usersCollection.insertOne({
        name,
        email,
        password,
        role: "user",
        createdAt: new Date(),
      });

      const token = jwt.sign({ email }, process.env.JWT_SECRET, { expiresIn: "1h" });
      res.status(201).send({ message: "User registered",token});
    });

    app.post("/login", async (req, res) => {
      const { email, password } = req.body;
      const user = await usersCollection.findOne({ email });
      if (!user) {
        return res.status(200).send("User not found");
      }

      if (user.password !== password) {
        return res.status(200).send("Wrong password");
      }
      const token = jwt.sign({ email }, process.env.JWT_SECRET, { expiresIn: "1h" });
      res.send({ message: "Login successful", token });
    });

    app.get("/user/profile", verifyToken, async (req, res) => {
      const { email } = req.user;
      console.log("profile");

      const user = await usersCollection.findOne({ email });

      res.status(200).send({
        user,
      });
    });

    app.listen(5000, () => {
      console.log("Server running on port 5000");
    });
  } finally {
  }
}
run().catch(console.dir);
