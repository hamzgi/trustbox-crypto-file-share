import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "TrustBox",
  description: "E2EE encrypted file storage and sharing"
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="ko">
      <body>{children}</body>
    </html>
  );
}
