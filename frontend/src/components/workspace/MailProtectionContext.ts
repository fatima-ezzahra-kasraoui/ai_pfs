import { createContext } from "react";

export const MailProtectionContext = createContext<(() => void) | null>(null);
