import { Strategy as ProviderStrategy } from 'passport-oauth2';
import {
    createOAuthAuthenticator,
    PassportOAuthAuthenticatorHelper,
    PassportOAuthDoneCallback,
    PassportProfile,
} from '@backstage/plugin-auth-node';

export const providerAuthenticator = createOAuthAuthenticator({
    defaultProfileTransform: PassportOAuthAuthenticatorHelper.defaultProfileTransform,
    scopes: {
        required: ['openid', 'profile', 'email'],
    },
    initialize({ callbackUrl, config }) {
        const clientId = config.getString('clientId');
        const clientSecret = config.getString('clientSecret');

        return PassportOAuthAuthenticatorHelper.from(
            new ProviderStrategy(
                {
                    clientID: clientId,
                    clientSecret: clientSecret,
                    authorizationURL: config.getString('authorizationUrl'),
                    tokenURL: config.getString('tokenUrl'),
                    callbackURL: callbackUrl,
                },
                (
                    accessToken: string,
                    refreshToken: string,
                    params: any,
                    fullProfile: PassportProfile,
                    done: PassportOAuthDoneCallback,
                ) => {
                    done(
                        undefined,
                        { fullProfile, params, accessToken },
                        { refreshToken },
                    );
                },
            ),
        );
    },
    async start(input, helper) {
        return helper.start(input, {});
    },

    async authenticate(input, helper) {
        return helper.authenticate(input);
    },

    async refresh(input, helper) {
        return helper.refresh(input);
    },
});