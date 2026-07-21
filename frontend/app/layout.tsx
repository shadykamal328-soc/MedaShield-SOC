import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SentraIQ SOC Next Clone",
  description: "Next.js comparison clone for the SentraIQ SOC dashboard"
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
