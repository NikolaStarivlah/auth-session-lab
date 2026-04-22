const fs = require("fs");
const path = require("path");

const attempts = {};

function writeLog(message) {
    const logPath = path.join(__dirname, "../logs/auth.log");
    fs.appendFileSync(logPath, `[${new Date().toISOString()}] ${message}\n`);
}

module.exports = function(req, res, next) {
    const ip = req.ip;
    const now = Date.now();

    if (!attempts[ip]) attempts[ip] = [];

    attempts[ip] = attempts[ip].filter(
        t => now - t < 60000
    );

    attempts[ip].push(now);

    if (attempts[ip].length > 5) {
        writeLog(`RATE LIMITED IP:${ip}`);
        return res.send("Too many requests. Try later.");
    }

    next();
};