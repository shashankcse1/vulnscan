import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AppShell } from './components/AppShell'
import { OverviewPage } from './pages/OverviewPage'
import { ScansPage } from './pages/ScansPage'
import { ScanDetailPage } from './pages/ScanDetailPage'
import { FindingsPage } from './pages/FindingsPage'
import { ReposPage } from './pages/ReposPage'
import { TeamPage } from './pages/TeamPage'
import { AppsPage } from './pages/AppsPage'
import { ZeroTrustPage } from './pages/ZeroTrustPage'
import { EdrPage } from './pages/EdrPage'
import { InventoryPage } from './pages/InventoryPage'
import { CompliancePage } from './pages/CompliancePage'
import { EuCompliancePage } from './pages/EuCompliancePage'
import { EuProofPage } from './pages/EuProofPage'
import { MsspPortalPage } from './pages/MsspPortalPage'
import { IssuesPage } from './pages/IssuesPage'
import { AccessPage } from './pages/AccessPage'
import { PosturePage } from './pages/PosturePage'
import { AsmPage } from './pages/AsmPage'
import { AdvancedPage } from './pages/AdvancedPage'
import { FortyPage } from './pages/FortyPage'
import { TwentyPage } from './pages/TwentyPage'
import { Next20Page } from './pages/Next20Page'
import { Plus20Page } from './pages/Plus20Page'
import { LeadershipPage } from './pages/LeadershipPage'
import { LeadershipDepthPage } from './pages/LeadershipDepthPage'
import { PortfolioPage } from './pages/PortfolioPage'
import { RegistriesPage } from './pages/RegistriesPage'
import { DetectPage } from './pages/DetectPage'
import { RuntimePage } from './pages/RuntimePage'
import { RiskPage } from './pages/RiskPage'
import { IastPage } from './pages/IastPage'
import { SchedulesPage } from './pages/SchedulesPage'
import { AuditPage } from './pages/AuditPage'
import { SettingsPage } from './pages/SettingsPage'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<OverviewPage />} />
          <Route path="dashboard" element={<Navigate to="/" replace />} />
          <Route path="scans" element={<ScansPage />} />
          <Route path="scans/:id" element={<ScanDetailPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="repos" element={<ReposPage />} />
          <Route path="team" element={<TeamPage />} />
          <Route path="apps" element={<AppsPage />} />
          <Route path="portfolio" element={<PortfolioPage />} />
          <Route path="registries" element={<RegistriesPage />} />
          <Route path="zero-trust" element={<ZeroTrustPage />} />
          <Route path="edr" element={<EdrPage />} />
          <Route path="inventory" element={<InventoryPage />} />
          <Route path="compliance" element={<CompliancePage />} />
          <Route path="eu-compliance" element={<EuCompliancePage />} />
          <Route path="eu-compliance/proof" element={<EuProofPage />} />
          <Route path="mssp" element={<MsspPortalPage />} />
          <Route path="issues" element={<IssuesPage />} />
          <Route path="access" element={<AccessPage />} />
          <Route path="posture" element={<PosturePage />} />
          <Route path="asm" element={<AsmPage />} />
          <Route path="advanced" element={<AdvancedPage />} />
          <Route path="forty" element={<FortyPage />} />
          <Route path="twenty" element={<TwentyPage />} />
          <Route path="next20" element={<Next20Page />} />
          <Route path="plus20" element={<Plus20Page />} />
          <Route path="leadership" element={<LeadershipPage />} />
          <Route path="leadership/depth" element={<LeadershipDepthPage />} />
          <Route path="detect" element={<DetectPage />} />
          <Route path="runtime" element={<RuntimePage />} />
          <Route path="risk" element={<RiskPage />} />
          <Route path="iast" element={<IastPage />} />
          <Route path="schedules" element={<SchedulesPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
