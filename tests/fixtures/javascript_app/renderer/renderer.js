"use strict";

const input = document.getElementById("name");
const result = document.getElementById("result");

document.getElementById("greet").addEventListener("click", async function () {
    result.textContent = await window.fixture.greet(input.value);
});
