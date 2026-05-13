import { coreServices, createBackendPlugin } from '@backstage/backend-plugin-api';

import { createRouter as createKeeperManifestRouter } from './router';

export { createRouter } from './router';

export const keeperManifestPlugin = createBackendPlugin({
  pluginId: 'keeper-manifest',
  register(env) {
    env.registerInit({
      deps: {
        config: coreServices.rootConfig,
        httpRouter: coreServices.httpRouter,
        logger: coreServices.logger,
      },
      async init({ config, httpRouter, logger }) {
        httpRouter.use(await createKeeperManifestRouter({ config, logger }));
      },
    });
  },
});

export default keeperManifestPlugin;
