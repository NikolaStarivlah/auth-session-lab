// Require Express.js framework for building web applications
const express = require("express");
// Require express-session middleware for managing user sessions
const session = require("express-session");
// Require body-parser middleware to parse incoming request bodies (deprecated in favor of express built-in, but used here for demo)
const bodyParser = require("body-parser");

const rateLimit = require("./middleware/rateLimit");// Require custom middleware for rate limiting login attempts to prevent brute-force attacks
const logger = require("./middleware/logger");// Require custom middleware for logging authentication attempts, including successful and failed logins, along with user and IP information for security monitoring and auditing purposes.
const lockout = require("./middleware/lockout");// Require custom middleware for handling user lockouts after multiple failed login attempts to enhance security by preventing brute-force attacks and unauthorized access.

const fs = require("fs");// Require the built-in file system module for reading and writing log files, which is used in the metrics and logs routes to analyze authentication activity and display logs to admin users.

// Initialize the Express application
const app = express();

// Set EJS as the template engine for rendering views
app.set("view engine", "ejs");
// Use body-parser middleware to parse URL-encoded data from forms
app.use(bodyParser.urlencoded({ extended: true }));

// Configure express-session middleware for session management. The secret is used to sign the session ID cookie, but it is weak and should be replaced with a stronger secret in a production environment. 
// The resave option is set to false to avoid resaving unchanged sessions, and saveUninitialized is set to true, which allows for session fixation vulnerabilities if not handled properly.
app.use(session({
    secret: "secretkey", // weak
    resave: false,
    saveUninitialized: true // allows session fixation
}));

// In-memory user store for demonstration purposes. In a real application, this would be replaced with a database and proper password hashing.
const users = [
    { username: "admin", password: "admin123", role: "admin" },
    { username: "user", password: "password", role: "user" }
];

// Login page
// GET route to display the login form to the user
app.get("/", (req, res) => {
    res.render("login");
});

app.post("/login", rateLimit, (req, res) => {
    const { username, password } = req.body;

    // Check if the user is currently locked out due to multiple failed login attempts. If so, log the lockout event and inform the user that their account is locked.
    if (lockout(username)) {
        logger(username, req.ip, false);
        return res.send("Account locked.");
    }

    const user = users.find(u => u.username === username);

    // Check if user exists and password matches. If not, record the failed login attempt and log the failure.
    if (!user) {
        logger(username, req.ip, false);
        return res.send("Invalid credentials");
    }

    if (user.password !== password) {
        lockout.recordFail(username);
        logger(username, req.ip, false);
        return res.send("Invalid credentials");
    }

    // Successful login - reset lockout state and log the successful authentication
    lockout.clear(username);
    logger(username, req.ip, true);

    req.session.user = user.username;
    req.session.role = user.role;

    res.redirect("/dashboard");
});

// Dashboard page - accessible to authenticated users. Checks the user's session for authentication before rendering the dashboard view with user information and role.
app.get("/dashboard", (req, res) => {
    if (!req.session.user) {
        return res.redirect("/");
    }

    res.render("dashboard", {
        user: req.session.user,
        role: req.session.role
    });
});

// Admin page - only accessible to users with the admin role. Checks the user's session for authentication and authorization before rendering the admin view.
app.get("/admin", (req, res) => {

    if (req.session.role !== "admin") {
        return res.send("Access denied");
    }

    res.render("admin");
});
// Metrics page - only accessible to admin users. Reads the authentication log file to analyze security metrics such as successful logins, failed logins, rate limits, and lockouts. It also identifies the most targeted user based on login attempts in the logs and renders the metrics view with this information.
app.get("/metrics", (req, res) => {

    if (!req.session.user || req.session.role !== "admin") {
        return res.send("Access denied");
    }
    const log = fs.readFileSync("./logs/auth.log", "utf8");// Read the authentication log file to analyze security metrics. The log file contains entries for login attempts, including results (success/fail), rate limits, and lockouts.
    const success = (log.match(/RESULT:SUCCESS/g) || []).length;// Count the number of successful login attempts by matching "RESULT:SUCCESS" in the log file and counting occurrences. This metric provides insight into how many times users successfully authenticated.
    const failed = (log.match(/RESULT:FAIL/g) || []).length;// Count the number of failed login attempts by matching "RESULT:FAIL" in the log file and counting occurrences. This metric helps identify potential brute-force attacks or user errors during authentication.
    const blocked = (log.match(/RATE LIMITED/g) || []).length;// Count the number of times login attempts were blocked due to rate limiting by matching "RATE LIMITED" in the log file and counting occurrences. This metric indicates how often the rate-limiting mechanism is triggered to prevent abuse.
    const lockouts = (log.match(/LOCKED USER/g) || []).length;// Count the number of user lockouts by matching "LOCKED USER" in the log file and counting occurrences. This metric shows how many times users were locked out due to multiple failed login attempts, which can indicate potential security issues or user difficulties with authentication.

    const users = {};// Object to count login attempts per user for identifying the most targeted user in the logs.
    const lines = log.split("\n");// Split the log file into individual lines to analyze each log entry for user activity.

// Iterate through each line of the log file to extract user information and count login attempts for each user.
    lines.forEach(line => {
        const match = line.match(/USER:(\w+)/);

        if (match) {
            const user = match[1];
            users[user] = (users[user] || 0) + 1;
        }
    });
// Determine the most targeted user by finding the user with the highest number of login attempts in the logs.
    let topUser = "None";
    let topCount = 0;
// Iterate through the users object to find the user with the most login attempts and store their username and count for display in the metrics view.
    for (let user in users) {
        if (users[user] > topCount) {
            topUser = user;
            topCount = users[user];
        }
    }
// Render the metrics view with the calculated security metrics and the most targeted user information to provide insights into authentication activity and potential security issues.
    res.render("metrics", {
        success,
        failed,
        blocked,
        lockouts,
        topUser,
        topCount
    });

});
app.get("/logs", (req, res) => {// GET route to display authentication logs. Only accessible to admin users.

    if (!req.session.user || req.session.role !== "admin") {// Check if the user is authenticated and has the admin role. If not, deny access.
        return res.send("Access denied");
    }

    const logs = fs.readFileSync("./logs/auth.log", "utf8");

    res.render("logs", { logs });

});

app.listen(3000, () => {
    console.log("Auth lab running on http://localhost:3000");
});