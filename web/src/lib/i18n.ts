import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import de from "./de";
import en from "./en";

const stored = localStorage.getItem("nv.lang");
const lang = stored === "de" || stored === "en" ? stored : navigator.language.toLowerCase().startsWith("de") ? "de" : "en";

void i18n.use(initReactI18next).init({
  resources: { de: { translation: de }, en: { translation: en } },
  lng: lang,
  fallbackLng: "en",
  interpolation: { escapeValue: false }, // React escapes
  returnNull: false,
});
document.documentElement.lang = lang;

export function setLanguage(l: "de" | "en") {
  localStorage.setItem("nv.lang", l);
  document.documentElement.lang = l;
  void i18n.changeLanguage(l);
}
export default i18n;
