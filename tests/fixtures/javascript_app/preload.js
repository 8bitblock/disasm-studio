"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("fixture", {
    greet: function (name) {
        return ipcRenderer.invoke("fixture:greeting", name);
    }
});
