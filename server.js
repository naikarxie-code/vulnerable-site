const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bodyParser = require('body-parser');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 3000;

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static('public'));

// Database Initialization
const dbPath = path.join(__dirname, 'users.db');
const dbExists = fs.existsSync(dbPath);
const db = new sqlite3.Database(dbPath);

db.serialize(() => {
    // Create users table
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        email TEXT
    )`);

    // Create comments table
    db.run(`CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        content TEXT,
        author TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Insert sample users if DB is new
    db.get("SELECT COUNT(*) as count FROM users", (err, row) => {
        if (row.count === 0) {
            db.run("INSERT INTO users (username, password, email) VALUES ('admin', 'admin123', 'admin@example.com')");
            db.run("INSERT INTO users (username, password, email) VALUES ('student', 'password123', 'student@college.edu')");
            console.log("Sample users inserted.");
        }
    });
});

// --- VULNERABLE ROUTES ---

/**
 * VULNERABILITY: SQL Injection
 * WHY IT'S DANGEROUS: Input is concatenated directly into the query string.
 * ATTACK: Pass "admin' --" as username to login without a password.
 * FIX: Use parameterized queries (e.g., db.get("SELECT ... WHERE username = ?", [username], ...))
 */
app.post('/login', (req, res) => {
    const { username, password } = req.body;

    // UNSAFE: String concatenation leads to SQL Injection
    const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    console.log("Executing Query:", query);

    db.get(query, (err, row) => {
        if (err) {
            return res.status(500).send(`Database Error: ${err.message}`);
        }
        if (row) {
            // Redirect to profile with the ID in the URL
            res.redirect(`/profile.html?id=${row.id}`);
        } else {
            res.status(401).send("Invalid credentials. <a href='/login.html'>Try again</a>");
        }
    });
});

/**
 * VULNERABILITY: IDOR (Insecure Direct Object Reference) & SQL Injection
 * WHY IT'S DANGEROUS: 
 * 1. The server trusts the 'id' parameter from the client without verifying ownership.
 * 2. The 'id' is used directly in a query.
 * ATTACK: Change ?id=2 to ?id=1 to see admin details. Or use ?id=1' OR '1'='1 for SQLi.
 * FIX: Check session/authentication to ensure a user can only access their own ID.
 */
app.get('/profile-data', (req, res) => {
    const id = req.query.id;

    // UNSAFE: Direct use of query parameter in SQL
    const query = `SELECT id, username, email FROM users WHERE id = ${id}`;

    db.get(query, (err, row) => {
        if (err) return res.status(500).json({ error: err.message });
        if (row) {
            res.json(row);
        } else {
            res.status(404).json({ error: "User not found" });
        }
    });
});

/**
 * VULNERABILITY: Stored XSS (Cross-Site Scripting)
 * WHY IT'S DANGEROUS: Content is stored and later rendered without escaping/sanitization.
 * ATTACK: Submit "<script>alert('Your cookie is: ' + document.cookie)</script>" as a comment.
 * FIX: Sanitize input on the backend (e.g., DOMPurify) and escape output on the frontend.
 */
app.post('/comment', (req, res) => {
    const { content, author } = req.body;

    db.run("INSERT INTO comments (content, author) VALUES (?, ?)", [content, author], function (err) {
        if (err) return res.status(500).send(err.message);
        res.redirect('/comments.html');
    });
});

app.get('/comments-data', (req, res) => {
    db.all("SELECT * FROM comments ORDER BY timestamp DESC", (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

/**
 * VULNERABILITY: Weak Password Reset / Information Disclosure
 * WHY IT'S DANGEROUS: Token is predictable and displayed directly to the user.
 * ATTACK: An attacker can guess the reset link for any user and take over their account.
 * FIX: Generate a cryptographically secure random token, store it in the DB with an expiry, and send it via email.
 */
app.post('/forgot-password', (req, res) => {
    const { username } = req.body;

    // Predictable token logic
    const token = `RESET-${username}-123`;

    res.send(`
        <div style="font-family: sans-serif; padding: 20px;">
            <h2>Password Reset Requested</h2>
            <p>For demonstration purposes, here is your "secret" reset token:</p>
            <code style="background: #eee; padding: 5px; border-radius: 4px;">${token}</code>
            <p>Navigate to: <code>/reset-password.html?token=${token}</code></p>
            <br>
            <a href="/login.html">Back to Login</a> 
        </div>
    `);
});

/**
 * UTILITY: Clear Database (For testing purposes)
 * Access this at /clear-database to reset the comments table.
 */
app.get('/clear-database', (req, res) => {
    db.run("DELETE FROM comments", (err) => {
        if (err) return res.status(500).send(err.message);
        res.send("<h1>Database Cleared!</h1><p>All comments have been deleted.</p><a href='/comments.html'>Back to Comments</a>");
    });
});

app.listen(PORT, () => {
    console.log(`Vulnerable Server running at http://localhost:${PORT}`);
    console.log(`WARNING: This server is intentionally insecure for educational use only.`);
});
