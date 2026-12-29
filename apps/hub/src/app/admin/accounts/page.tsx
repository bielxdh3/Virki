import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { hasActiveSecurityElevation } from "@virki/auth/administration";
import { createSessionCsrfToken } from "../../../lib/session-csrf";
import { prisma } from "@virki/database";
import { requireAdminPage } from "../../../lib/admin-page";
import { createAccountAction } from "../actions";
import { AccountStateRow } from "./account-state-control";
import { AccountCreateFeedback } from "./account-create-feedback";
import { AccountStateFeedback } from "./account-state-feedback";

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
    <header className="page-header"><h1>Contas</h1></header>
    <AccountCreateFeedback error={params.error} elevationActive={accountElevationActive} />
    <AccountStateFeedback error={params.error} />
    <section className="surface" aria-labelledby="create-account"><h2 id="create-account">Provisionar conta</h2>
      <form action={createAccountAction} className="form-stack">
        <input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} />
        <label>Nome<input name="displayName" autoComplete="name" maxLength={80} /></label>
        <label>E-mail<input name="email" type="email" autoComplete="email" required maxLength={254} /></label>
        <button className="button-primary" type="submit">Criar conta</button>
      </form>
    </section>
    <section className="surface"><h2>Usuários ({users.length}{users.length === 100 ? "+" : ""})</h2>
      {users.length > 0 ? <div className="row-list">{users.map((user) => <AccountStateRow key={user.id} user={{ ...user, projectGrantCount: user._count.projectGrants }} csrf={csrf} />)}</div> : null}
    </section>
  </main>;
}
