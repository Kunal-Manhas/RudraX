import React from "react";
import { createRoot } from "react-dom/client";
import Analysis from "./pages/Analysis";

import "./style.css";

createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <Analysis />
  </React.StrictMode>
);
