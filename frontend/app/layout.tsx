import type { Metadata } from "next";
import localFont from "next/font/local";
import { Shell } from "@/components/Shell";
import "./globals.css";

const geistSans = localFont({
  src: "./fonts/GeistVF.woff",
  variable: "--font-geist-sans",
  weight: "100 900",
});
const geistMono = localFont({
  src: "./fonts/GeistMonoVF.woff",
  variable: "--font-geist-mono",
  weight: "100 900",
});

export const metadata: Metadata = {
  title: "DataSentinel · NovaBharat Digital",
  description:
    "Real-Time Privacy Intelligence, Compliance & Remediation Platform for DPDPA 2023.",
  icons: { icon: "/logo.png" },
  openGraph: {
    title: "DataSentinel · NovaBharat Digital",
    description: "Real-Time Privacy Intelligence, Compliance & Remediation Platform for DPDPA 2023.",
    images: ["/og.png"],
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className={`${geistSans.variable} ${geistMono.variable} antialiased`}>
        <Shell>{children}</Shell>
      </body>
    </html>
  );
}
