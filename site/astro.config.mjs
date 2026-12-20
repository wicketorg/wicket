import { defineConfig, passthroughImageService } from "astro/config";

export default defineConfig({
  site: "https://wicket.chat",
  output: "static",
  image: {
    service: passthroughImageService(),
  },
});
