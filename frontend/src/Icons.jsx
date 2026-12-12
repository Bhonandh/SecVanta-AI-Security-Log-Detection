import { Activity, BrainCircuit, CircleAlert, FileSearch, FolderOpen, LayoutDashboard,
  RefreshCw, Search, Server, Settings, ShieldAlert, Users } from 'lucide-react';

const icons = {
  activity: Activity,
  analysis: FileSearch,
  anomalies: BrainCircuit,
  critical: CircleAlert,
  entities: Users,
  findings: ShieldAlert,
  incidents: FolderOpen,
  overview: LayoutDashboard,
  refresh: RefreshCw,
  search: Search,
  settings: Settings,
  sources: Server,
};

export default function Icon({ name }) {
  const Component = icons[name];
  return <Component size={16} strokeWidth={1.5} aria-hidden="true" focusable="false" />;
}