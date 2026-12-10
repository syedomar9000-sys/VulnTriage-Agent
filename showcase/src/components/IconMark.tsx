import {
  Braces,
  Command,
  Database,
  FileCode2,
  FolderSearch,
  Gauge,
  GitBranch,
  KeyRound,
  PackageOpen,
  ScanSearch,
  ShieldAlert,
  Sparkles,
  Terminal,
  WandSparkles,
  Waypoints,
  type LucideIcon,
} from 'lucide-react'

const icons: Record<string, LucideIcon> = {
  braces: Braces,
  command: Command,
  database: Database,
  folder: FolderSearch,
  gauge: Gauge,
  key: KeyRound,
  package: PackageOpen,
  route: Waypoints,
  scan: ScanSearch,
  sparkles: Sparkles,
  terminal: Terminal,
  wand: WandSparkles,
  git: GitBranch,
  code: FileCode2,
}

interface IconMarkProps {
  name: string
  size?: number
}

export function IconMark({ name, size = 21 }: IconMarkProps) {
  const Icon = icons[name] ?? ShieldAlert
  return <Icon size={size} strokeWidth={1.7} aria-hidden="true" />
}
