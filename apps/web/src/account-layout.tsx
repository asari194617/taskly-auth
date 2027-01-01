import { Button, CharcoalProvider } from "@charcoal-ui/react";
import type { ReactNode } from "react";
import { AuthFooter } from "./auth-footer";
import { AuthHeader } from "./auth-header";
import { tr } from "./i18n";

type AccountPage = "profile" | "security" | "login-history";

const pages: { id: AccountPage; href: string; labelJa: string; labelEn: string }[] = [
  { id: "profile", href: "/profile", labelJa: "アカウント", labelEn: "Account" },
  { id: "security", href: "/security", labelJa: "認証設定", labelEn: "Authentication" },
  { id: "login-history", href: "/login-history", labelJa: "ログイン履歴", labelEn: "Login history" },
];

export function AccountLayout({ page, children }: { page: AccountPage; children: ReactNode }) {
  return <CharcoalProvider>
    <div className="account-page">
      <AuthHeader>
        <Button type="button" onClick={() => location.replace("/logout?from=account")}>
          {tr("ログアウト", "Sign out")}
        </Button>
      </AuthHeader>
      <div className="account-layout">
        <nav className="account-menu" aria-label={tr("アカウントメニュー", "Account menu")}>
          {pages.map((item) => (
            <a key={item.id} href={item.href} aria-current={item.id === page ? "page" : undefined}>
              {tr(item.labelJa, item.labelEn)}
            </a>
          ))}
        </nav>
        <main className="account-content">{children}</main>
      </div>
      <AuthFooter showReturnLink />
    </div>
  </CharcoalProvider>;
}
