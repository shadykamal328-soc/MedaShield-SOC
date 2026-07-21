"use client";

import { FormEvent, Suspense, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { ShieldCheck } from "lucide-react";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [username, setUsername] = useState("admin_sentra");
  const [password, setPassword] = useState("admin_sentra");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError("");
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username, password })
    });
    setLoading(false);
    if (!response.ok) {
      setError("Invalid SentraIQ credentials.");
      return;
    }
    router.push(searchParams.get("next") || "/dashboard/overview");
  }

  return (
    <main className="login-screen">
      <form className="login-card" onSubmit={submit}>
        <div className="brand-mark">
          <ShieldCheck size={24} />
        </div>
        <h1>SentraIQ SOC</h1>
        <p>Sign in to the Next.js comparison clone.</p>
        <div className="form-stack">
          <input className="field" value={username} onChange={(event) => setUsername(event.target.value)} aria-label="Username" />
          <input
            className="field"
            value={password}
            type="password"
            onChange={(event) => setPassword(event.target.value)}
            aria-label="Password"
          />
          {error ? <div className="error-text">{error}</div> : null}
          <button className="submit-button" disabled={loading}>
            {loading ? "Signing in..." : "Sign in"}
          </button>
        </div>
      </form>
    </main>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={<main className="login-screen"><div className="skeleton" style={{ width: 420 }} /></main>}>
      <LoginForm />
    </Suspense>
  );
}
