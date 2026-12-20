import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { hasActiveSecurityElevation } from "@virki/auth/administration";
import { createSessionCsrfToken } from "../../../lib/session-csrf";
import { prisma } from "@virki/database";
import { requireAdminPage } from "../../../lib/admin-page";
import { createAccountAction } from "../actions";
import { AccountStateRow } from "./account-state-control";
import { AccountCreateFeedback } from "./account-create-feedback";

export const dynamic = "force-dynamic";

export default async function AccountsPage({ searchParams }: { searchParams: Promise<{ status?: string; error?: string }> }) {
  const session = await requireAdminPage();
  const params = await searchParams;
  const [users, csrf, accountElevationActive] = await Promise.all([
    prisma.user.findMany({ where: { role: "USER" }, select: { id: true, email: true, displayName: true, isActive: true, accountStatus: true, secondFactorMethod: true, createdAt: true, _count: { select: { sessions: true, projectGrants: true } } }, orderBy: [{ createdAt: "desc" }, { id: "desc" }], take: 100 }),
    createSessionCsrfToken("admin-accounts"),
    hasActiveSecurityElevation(session.user.id, session.id, "ACCOUNT_STATE_CHANGE")
  ]);

  return <main className="admin-main" id="admin-content" tabIndex={-1}>
    <header className="page-header"><div><p className="eyebrow">Administração</p><h1>Contas</h1><p>Provisione e suspenda contas USER. A suspensão encerra todas as sessões.</p></div></header>
    {params.status && <p className="form-success" role="status">{params.status === "created" ? "Conta criada. O convite será enviado por e-mail e expira em 72 horas." : "Alteração concluída."}</p>}
    <AccountCreateFeedback error={params.error} elevationActive={accountElevationActive} />
    <section className="surface" aria-labelledby="create-account"><h2 id="create-account">Provisionar conta</h2>
      <form action={createAccountAction} className="form-stack">
        <input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} />
        <label>Nome<input name="displayName" autoComplete="name" maxLength={80} /></label>
        <label>E-mail<input name="email" type="email" autoComplete="email" required maxLength={254} /></label>
        <p className="muted">A pessoa receberá por e-mail um link de uso único, válido por 72 horas, para definir a própria senha. O administrador nunca conhece a senha.</p>
        <button className="button-primary" type="submit">Criar conta</button>
      </form>
    </section>
    <section className="surface"><h2>Usuários ({users.length}{users.length === 100 ? "+" : ""})</h2>
      {users.length === 0 ? <p className="muted">Nenhuma conta USER cadastrada.</p> : <div className="row-list">{users.map((user) => <AccountStateRow key={user.id} user={{ ...user, projectGrantCount: user._count.projectGrants }} csrf={csrf} />)}</div>}
    </section>
  </main>;
}
