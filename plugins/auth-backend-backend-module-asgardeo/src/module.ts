import { createBackendModule } from '@backstage/backend-plugin-api';
import { authProvidersExtensionPoint, createOAuthProviderFactory } from '@backstage/plugin-auth-node';
import { providerAuthenticator } from './authenticatior';
import { stringifyEntityRef } from '@backstage/catalog-model';

export const authModuleAsgardeoProvider = createBackendModule({
  pluginId: 'auth',
  moduleId: 'asgardeo-provider',
  register(reg) {
    reg.registerInit({
      deps: {
        providers: authProvidersExtensionPoint,
      },
      async init({ providers }) {
        providers.registerProvider({
          providerId: 'asgardeo',
          factory: createOAuthProviderFactory({
            authenticator: providerAuthenticator,
            async signInResolver({ profile }, ctx) {
              if (!profile.email) {
                throw new Error('No email found in user profile');
              }

              const [localPart, domain] = profile.email.split('@');

              if (domain !== 'gmail.com') {
                throw new Error(
                  `Login failed, '${profile.email}' does not belong to the expected domain`,
                );
              }

              // Use signInWithoutCatalogUser to allow login without pre-existing entity
              const userEntityRef = stringifyEntityRef({
                kind: 'User',
                name: localPart,
                namespace: 'default',
              });

              return ctx.issueToken({
                claims: {
                  sub: userEntityRef,
                  ent: [userEntityRef],
                },
              });
            }
          }),
        });
      },
    });
  },
});

export default authModuleAsgardeoProvider;
