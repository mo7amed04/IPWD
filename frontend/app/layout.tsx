import type { Metadata } from "next";
import { JetBrains_Mono } from "next/font/google";
import "./globals.css";

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-jetbrains-mono",
  subsets: ["latin"],
  weight: ["400", "500", "700"], // optional but recommended
});

export const metadata: Metadata = {
  title: "IPWD",
  description: "IPWD Platform",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body
        className={`${jetbrainsMono.variable} font-sans antialiased`}
        style={{ fontFamily: "var(--font-jetbrains-mono)" }}
      >
        {children}
      </body>
    </html>
  );
}