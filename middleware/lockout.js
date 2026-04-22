const fs = require("fs");
const path = require("path");

const failedAttempts = {};
const lockedAccounts = {};

function writeLog(message) {
    const logPath = path.join(__dirname, "../logs/auth.log");
    fs.appendFileSync(logPath, `[${new Date().toISOString()}] ${message}\n`);
}

function lockout(username) {
    const now = Date.now();

    if (lockedAccounts[username] && lockedAccounts[username] > now) {
        writeLog(`LOCKED USER:${username}`);
        return true;
    }

    return false;
}

lockout.recordFail = function(username) {
    const now = Date.now();

    if (!failedAttempts[username]) {
        failedAttempts[username] = [];
    }

    failedAttempts[username] = failedAttempts[username].filter(
        t => now - t < 300000
    );

    failedAttempts[username].push(now);

    if (failedAttempts[username].length >= 3) {
        lockedAccounts[username] = now + 300000;
        failedAttempts[username] = [];
        writeLog(`ACCOUNT LOCKED USER:${username}`);
    }
};

lockout.clear = function(username) {
    failedAttempts[username] = [];
};

module.exports = lockout;