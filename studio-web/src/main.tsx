import React from 'react'
import ReactDOM from 'react-dom/client'
import { AdminApp } from './AdminApp'
import { ErrorBoundary } from './components/ErrorBoundary'
import { installClientErrorReporter } from './lib/clientErrors'
import { authHeaders } from './adminApi'
import { startBranding } from './lib/branding'
import './admin.css'
import './styles.css'
import './responsive.css'

installClientErrorReporter({ source: 'admin', headers: authHeaders })

// Also sets the tab's title.
startBranding()

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <AdminApp />
    </ErrorBoundary>
  </React.StrictMode>,
)
