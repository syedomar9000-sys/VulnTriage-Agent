import { ArrowUpRight, BriefcaseBusiness, GitBranch, ShieldCheck } from 'lucide-react'
import { siteContent } from '../content'

const currentYear = new Date().getFullYear()

export function Footer() {
  const { builder, projectName, footerProjectNote } = siteContent
  return (
    <footer className="site-footer">
      <div className="section-shell footer-inner">
        <div className="footer-brand">
          <a className="brand-lockup" href="#top"><span className="brand-icon"><ShieldCheck size={19} /></span><span>{projectName}</span></a>
          <p>{footerProjectNote}</p>
        </div>
        {builder.name && <div className="footer-builder"><span>{builder.name}</span><small>{builder.role}</small></div>}
        {(builder.githubUrl || builder.linkedinUrl) && <div className="footer-socials">
          {builder.githubUrl && <a href={builder.githubUrl} target="_blank" rel="noreferrer" aria-label={siteContent.ui.footerGithubLabel}><GitBranch size={17} /><ArrowUpRight size={11} /></a>}
          {builder.linkedinUrl && <a href={builder.linkedinUrl} target="_blank" rel="noreferrer" aria-label={siteContent.ui.footerLinkedinLabel}><BriefcaseBusiness size={16} /><ArrowUpRight size={11} /></a>}
        </div>}
        <div className="footer-meta"><span>{siteContent.ui.footerCopyright} {currentYear} {builder.name || projectName}</span></div>
      </div>
    </footer>
  )
}
