import { z } from "zod";

// Configure before application schemas are evaluated; preserve strict CSP.
z.config({ jitless: true });
