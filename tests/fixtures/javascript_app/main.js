"use strict";

const { app, BrowserWindow, ipcMain } = require("electron");
const path = require("node:path");
const messages = require("./modules/messages.cjs");

function createWindow() {
    const window = new BrowserWindow({
        width: 800,
        height: 600,
        webPreferences: {
            contextIsolation: true,
            nodeIntegration: false,
            preload: path.join(__dirname, "preload.js")
        }
    });
    window.loadFile(path.join(__dirname, "renderer", "index.html"));
    return window;
}

ipcMain.handle("fixture:greeting", function (_event, name) {
    return messages.makeGreeting(String(name));
});

app.whenReady().then(createWindow);
app.on("window-all-closed", function () {
    app.quit();
});
