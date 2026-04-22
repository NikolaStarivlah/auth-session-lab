const fs = require("fs");
const path = require("path");

module.exports = function(username, ip, success) {
    const logPath = path.join(__dirname, "../logs/auth.log");

    const line =
        `[${new Date().toISOString()}] IP:${ip} USER:${username} RESULT:${success ? "SUCCESS" : "FAIL"}\n`;

    fs.appendFileSync(logPath, line);
};