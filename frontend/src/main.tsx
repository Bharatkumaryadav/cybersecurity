import '@fontsource/lato/400.css'
import '@fontsource/lato/700.css'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App'
import './styles.css'

createRoot(document.getElementById('root')!).render(<BrowserRouter><App /></BrowserRouter>)
