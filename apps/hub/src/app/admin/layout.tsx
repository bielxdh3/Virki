import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { createSessionCsrfToken } from "../../lib/session-csrf";
import { headers } from "next/headers";
import { getSurface, trustedReturnTo } from "../../lib/surface";
import { requireAdminPage } from "../../lib/admin-page";
import { ProtectedPageLifecycle } from "../protected-page-lifecycle";

const navigation = [
  ["/admin/accounts", "Contas"],
  ["/admin/access", "Acessos"],
  ["/admin/security", "Segurança"],
  ["/account/security", "Segurança da conta"],
  ["/admin/audit", "Auditoria"],
  ["/admin/connections", "Conexões"]
] as const;

export const dynamic = "force-dynamic";

export default async function AdminLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const session = await requireAdminPage();
  const requestHeaders = await headers();
  const surface = getSurface(requestHeaders);
  const csrf = await createSessionCsrfToken("logout");
  const currentPath = trustedReturnTo(requestHeaders, surface, session.user.role);
  const currentPathname = currentPath?.split("?", 1)[0];

  return (
    <>
    <ProtectedPageLifecycle />
    <div className="admin-shell" data-protected-page-content>
      <a className="skip-link" href="#admin-content">Ir para o conteúdo</a>
      <aside className="admin-sidebar">
        <a className="brand" href="/admin/accounts">Virki · Admin</a>
        <nav className="admin-nav" aria-label="Admin">
          {navigation.map(([href, label]) => <a href={href} key={href} aria-current={currentPathname === href || currentPathname?.startsWith(`${href}/`) ? "page" : undefined}>{label}</a>)}
        </nav>
        <form action="/api/logout" method="post">
          <input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} />
          <button type="submit">Sair</button>
        </form>
      </aside>
      {children}
    </div>
    </>
  );
}
