import { useEffect, useState } from "react";
import { api } from "./api";
import { LoginForm } from "./components/LoginForm";
import { Dashboard } from "./Dashboard";

type AuthState = { status: "loading" } | { status: "anonymous" } | { status: "authenticated"; username: string };

export function App() {
  const [auth, setAuth] = useState<AuthState>({ status: "loading" });

  useEffect(() => {
    api
      .me()
      .then(({ username }) => setAuth({ status: "authenticated", username }))
      .catch(() => setAuth({ status: "anonymous" }));
  }, []);

  if (auth.status === "loading") {
    return <p className="p-6 text-slate-400">Chargement…</p>;
  }
  if (auth.status === "anonymous") {
    return (
      <LoginForm
        onLogin={async (username, password) => {
          const user = await api.login(username, password);
          setAuth({ status: "authenticated", username: user.username });
        }}
      />
    );
  }
  return (
    <Dashboard
      username={auth.username}
      onLogout={() => {
        void api.logout().finally(() => setAuth({ status: "anonymous" }));
      }}
    />
  );
}
