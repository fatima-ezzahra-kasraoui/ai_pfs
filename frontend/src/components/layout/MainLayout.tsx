import { useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { Header } from "./Header";
import { Sidebar } from "./Sidebar";

export function MainLayout() {
  const [collapsed, setCollapsed] = useState(false);
  // Le Workspace occupe toute la hauteur : pas de défilement global, chaque panneau défile séparément.
  const { pathname } = useLocation();
  const full = pathname.startsWith("/workspace") || pathname.startsWith("/monitor");
  return (
    <div className={full ? "as-shell as-full flex min-h-screen" : "as-shell flex min-h-screen"}>
      <a className="skip" href="#main">
        Aller au contenu
      </a>
      <Sidebar collapsed={collapsed} onToggle={() => setCollapsed((c) => !c)} />
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <Header />
        <main id="main" tabIndex={-1} className="w-full min-h-0 flex-1">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
