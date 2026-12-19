import i18n, { type BackendModule } from 'i18next'
import { initReactI18next } from 'react-i18next'
import zh from './locales/zh.json'

const LANG_KEY = 'lang'

function getInitialLang(): string {
  const stored = localStorage.getItem(LANG_KEY)
  if (stored === 'zh' || stored === 'zh-TW' || stored === 'en') return stored
  const browserLanguage = navigator.language.toLowerCase()
  if (browserLanguage.startsWith('zh-hant') || browserLanguage.startsWith('zh-tw') || browserLanguage.startsWith('zh-hk') || browserLanguage.startsWith('zh-mo')) return 'zh-TW'
  return browserLanguage.startsWith('zh') ? 'zh' : 'en'
}

// Keep the complete fallback available even if a language chunk fails.
const locales: BackendModule = {
  type: 'backend',
  init() {},
  read(language, _namespace, done) {
    if (language !== 'zh-TW' && language !== 'en') {
      done(null, zh)
      return
    }
    const load = language === 'en' ? import('./locales/en.json') : import('./locales/zh-TW.json')
    load.then(bundle => done(null, bundle.default)).catch(error => done(error, false))
  },
}

i18n.use(locales).use(initReactI18next).init({
  resources: { zh: { translation: zh } },
  partialBundledLanguages: true,
  supportedLngs: ['zh', 'zh-TW', 'en'],
  lng: getInitialLang(),
  fallbackLng: {
    'zh-TW': ['zh'],
    default: ['zh'],
  },
  interpolation: {
    escapeValue: false,
  },
})

export default i18n
