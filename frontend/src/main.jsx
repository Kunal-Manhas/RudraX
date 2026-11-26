import React from "react";
import { createRoot } from "react-dom/client";
import Analysis from "./pages/Analysis";
import CloudAccess from "./components/CloudAccess";
import "./tailwind.css";

import "./style.css";
import "./workspace.css";

createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <CloudAccess><Analysis /></CloudAccess>
  </React.StrictMode>
);
