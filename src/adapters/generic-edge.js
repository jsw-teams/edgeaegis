import config from "../../aegis.config.js";
import { createEdgeRuntimeAdapter } from "./edge-runtime.js";

// Generic edge builds trust a single explicitly selected platform header.
// Missing or unsupported selection means no platform IP is trusted.
export default createEdgeRuntimeAdapter(config.clientIpPlatform);
