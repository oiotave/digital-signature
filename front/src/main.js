/** Ponto de entrada isolado: nenhum módulo importa o backend Python. */
import { startApp } from "./app.js";

startApp(document.getElementById("app"));
