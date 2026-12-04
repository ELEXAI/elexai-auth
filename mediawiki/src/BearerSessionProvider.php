<?php

declare(strict_types=1);

namespace MediaWiki\Extension\ElexaiAuth;

use Elexai\Auth\AuthSettings;
use Elexai\Auth\Guard;
use Elexai\Auth\InvalidToken;
use Elexai\Auth\TokenValidator;
use Elexai\Auth\User as ElexaiUser;
use HttpError;
use MediaWiki\Api\ApiUsageException;
use MediaWiki\Request\WebRequest;
use MediaWiki\Session\SessionBackend;
use MediaWiki\Session\SessionInfo;
use MediaWiki\Session\SessionProvider;
use MediaWiki\Session\UserInfo;
use MediaWiki\User\UserIdentityLookup;
use Wikimedia\Rdbms\IConnectionProvider;

/**
 * Signs in Action API and REST API requests that carry an ELEXAI access token
 * ("Authorization: Bearer <token>") as the wiki account linked to that person.
 *
 * Browser logins are left to the OpenID Connect and PluggableAuth extensions;
 * this provider is for scripts and services, such as LinkingTK writing
 * approved links to Wikibase on a user's behalf. It never creates accounts.
 * A token that is present but invalid, lacks the required role or belongs to
 * nobody on the wiki is refused; it never falls back to an anonymous edit.
 */
class BearerSessionProvider extends SessionProvider {

	private bool $isApiRequest;
	private ?TokenValidator $validator;

	/**
	 * @param IConnectionProvider $dbProvider
	 * @param UserIdentityLookup $userLookup
	 * @param array $params
	 *  - isApiRequest: override API detection (tests)
	 *  - validator: a ready TokenValidator (tests)
	 */
	public function __construct(
		private readonly IConnectionProvider $dbProvider,
		private readonly UserIdentityLookup $userLookup,
		array $params = []
	) {
		parent::__construct();
		$this->isApiRequest = $params['isApiRequest'] ?? ( defined( 'MW_API' ) || defined( 'MW_REST_API' ) );
		$this->validator = $params['validator'] ?? null;
	}

	/** @inheritDoc */
	public function provideSessionInfo( WebRequest $request ) {
		if ( !$this->isApiRequest ) {
			return null;
		}
		$header = $request->getHeader( 'Authorization' );
		$token = Guard::bearerToken( $header === false ? null : $header );
		if ( $token === null ) {
			// No bearer token: other providers (cookies, bot passwords, OAuth) decide.
			return null;
		}

		try {
			$user = $this->validator()->validate( $token );
		} catch ( InvalidToken $e ) {
			$this->logger->info( 'ElexaiAuth: invalid token: {reason}', [ 'reason' => $e->getMessage() ] );
			return $this->refuse( 401, 'elexaiauth-invalid-token', $e->getMessage() );
		}

		$role = $this->getConfig()->get( 'ElexaiAuthRequiredRole' );
		if ( $role && !$user->hasRole( $role ) ) {
			return $this->refuse( 403, 'elexaiauth-missing-role', $role );
		}

		$userId = $this->findWikiUser( $user );
		if ( $userId === null ) {
			return $this->refuse( 403, 'elexaiauth-no-account', $user->username ?? $user->sub );
		}

		return new SessionInfo( SessionInfo::MAX_PRIORITY, [
			'provider' => $this,
			// The same token maps to the same session, which keeps CSRF tokens valid.
			'id' => $this->hashToSessionId( $token ),
			'userInfo' => UserInfo::newFromId( $userId, true ),
			'persisted' => false,
			'forceUse' => true,
			'metadata' => [ 'elexaiSub' => $user->sub ],
		] );
	}

	/**
	 * The local user ID for the token's person, or null if there is none.
	 */
	private function findWikiUser( ElexaiUser $user ): ?int {
		$mapping = $this->getConfig()->get( 'ElexaiAuthUserMapping' );
		if ( $mapping === 'username' ) {
			$name = $user->username === null ? false : $this->userNameUtils->getCanonical( $user->username );
			if ( $name === false ) {
				return null;
			}
			$identity = $this->userLookup->getUserIdentityByName( $name );
			return $identity && $identity->isRegistered() ? $identity->getId() : null;
		}

		// "openidconnect": the account the OpenID Connect extension linked to this
		// issuer and subject at the person's first browser login. It stores the
		// configured provider URL, with or without a trailing slash.
		$issuer = rtrim( $this->validator()->settings->issuer, '/' );
		$id = $this->dbProvider->getReplicaDatabase()->newSelectQueryBuilder()
			->select( 'oidc_user' )
			->from( 'openid_connect' )
			->where( [ 'oidc_subject' => $user->sub, 'oidc_issuer' => [ $issuer, $issuer . '/' ] ] )
			->caller( __METHOD__ )
			->fetchField();
		return $id === false ? null : (int)$id;
	}

	private function validator(): TokenValidator {
		if ( $this->validator === null ) {
			$config = $this->getConfig();
			$issuer = $config->get( 'ElexaiAuthIssuer' );
			if ( !$issuer ) {
				throw new InvalidToken( '$wgElexaiAuthIssuer is not set' );
			}
			$this->validator = new TokenValidator( new AuthSettings(
				issuer: rtrim( $issuer, '/' ),
				audience: $config->get( 'ElexaiAuthAudience' ) ?: null,
				jwksUrl: $config->get( 'ElexaiAuthJwksUrl' ) ?: null,
				leeway: (int)$config->get( 'ElexaiAuthLeeway' ),
			) );
		}
		return $this->validator;
	}

	/**
	 * Refuse the request. On the Action API this is an API error with the given
	 * HTTP status; the REST API has no hook for it (T252591), so the request
	 * ends here with an HTTP error instead. That happens during setup, before
	 * the user's language is known, so the text is in the wiki's language.
	 */
	private function refuse( int $status, string $key, string ...$params ): SessionInfo {
		$msg = wfMessage( $key, ...$params );
		if ( defined( 'MW_REST_API' ) ) {
			throw new HttpError( $status, $msg->inContentLanguage()->text() );
		}
		$this->getHookContainer()->register(
			'ApiBeforeMain',
			static function () use ( $msg, $status ) {
				throw ApiUsageException::newWithMessage( null, $msg, null, null, $status );
			}
		);
		return new SessionInfo( SessionInfo::MAX_PRIORITY, [
			'provider' => $this,
			'id' => $this->hashToSessionId( 'elexai-refused' ),
			'userInfo' => UserInfo::newAnonymous(),
			'persisted' => false,
		] );
	}

	/** @inheritDoc */
	public function persistsSessionId() {
		return false;
	}

	/** @inheritDoc */
	public function canChangeUser() {
		return false;
	}

	/** @inheritDoc */
	public function persistSession( SessionBackend $session, WebRequest $request ) {
		// Nothing to store: every request brings its token.
	}

	/** @inheritDoc */
	public function unpersistSession( WebRequest $request ) {
	}

	/** @inheritDoc */
	public function getVaryHeaders() {
		return [ 'Authorization' => null ];
	}

	/** @inheritDoc */
	public function safeAgainstCsrf() {
		// Browsers never attach a bearer token by themselves.
		return true;
	}
}
