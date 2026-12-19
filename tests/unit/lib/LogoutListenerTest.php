<?php
/**
 * Copyright (C) 2026 TaKeN.PL Usługi Informatyczne Marek Królikowski
 * Original author: Marek Królikowski (TaKeN)
 * Original project: https://github.com/takenek/impersonate
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * See LICENSE and COPYRIGHT for the license and the AGPL section 7 attribution terms.
 *
 * @author    Marek Królikowski (TaKeN)
 * @link      https://github.com/takenek
 * @license   AGPL-3.0-or-later
 *
 * This program is free software: you can redistribute it and/or modify it under the terms of the
 * GNU Affero General Public License as published by the Free Software Foundation, either version 3
 * of the License, or (at your option) any later version.
 */

namespace OCA\Impersonate\Tests\Unit\Lib;

use OCA\Impersonate\LogoutListener;
use OCA\Impersonate\Util;
use OCP\ILogger;
use OCP\IRequest;
use OCP\IUser;
use OCP\IUserSession;
use PHPUnit\Framework\MockObject\MockObject;
use Symfony\Component\EventDispatcher\GenericEvent;
use Test\TestCase;

class LogoutListenerTest extends TestCase {
	/** @var Util|MockObject */
	private $util;
	/** @var IUserSession|MockObject */
	private $userSession;
	/** @var IRequest|MockObject */
	private $request;
	/** @var ILogger|MockObject */
	private $logger;
	/** @var LogoutListener */
	private $listener;

	protected function setUp(): void {
		parent::setUp();
		$this->util = $this->createMock(Util::class);
		$this->userSession = $this->createMock(IUserSession::class);
		$alice = $this->createMock(IUser::class);
		$alice->method('getUID')->willReturn('alice');
		$this->userSession->method('getUser')->willReturn($alice);
		$this->request = $this->createMock(IRequest::class);
		$this->request->method('getRemoteAddress')->willReturn('10.0.0.1');
		$this->logger = $this->createMock(ILogger::class);
		$this->listener = new LogoutListener(
			$this->util,
			$this->userSession,
			$this->request,
			$this->logger
		);
	}

	/**
	 * @param array<string, string> $headers request headers (missing ones are '', as in core)
	 */
	private function request(string $method, string $path, bool $csrfOk = true, array $headers = []): void {
		$this->request->method('getMethod')->willReturn($method);
		$this->request->method('getPathInfo')->willReturn($path);
		$this->request->method('getRawPathInfo')->willReturn($path);
		$this->request->method('passesCSRFCheck')->willReturn($csrfOk);
		$this->request->method('getHeader')->willReturnCallback(function (string $name) use ($headers) {
			return $headers[$name] ?? '';
		});
	}

	private const CLICK = ['Sec-Fetch-Mode' => 'navigate', 'Sec-Fetch-Dest' => 'document', 'Sec-Fetch-User' => '?1', 'Sec-Fetch-Site' => 'same-origin'];

	public function testNotImpersonating(): void {
		$this->util->method('getImpersonatorUid')->willReturn(null);
		$this->util->expects($this->never())->method('stopImpersonation');
		$this->util->expects($this->never())->method('endImpersonation');
		$event = new GenericEvent(null, ['cancel' => false]);
		$this->listener->onPreLogout($event);
		$this->assertFalse($event->getArgument('cancel'));
	}

	public function testEventWithoutCancelArgumentIsIgnored(): void {
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->util->expects($this->never())->method('stopImpersonation');
		$this->util->expects($this->never())->method('endImpersonation');
		$this->listener->onPreLogout(new GenericEvent(null, []));
	}

	public function testUserLogoutSwitchesBack(): void {
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->request('GET', '/logout');
		// Util announces the end itself, for every way an impersonation ends
		$this->util->expects($this->once())->method('stopImpersonation')->willReturn(true);
		$this->util->expects($this->never())->method('endImpersonation');
		$this->logger->expects($this->once())->method('warning')->with(
			$this->stringContains('stopped impersonating'),
			$this->callback(function (array $context) {
				return $context['impersonator'] === 'admin' && $context['target'] === 'alice' && $context['remote'] === '10.0.0.1';
			})
		);
		$event = new GenericEvent(null, ['cancel' => false]);
		$this->listener->onPreLogout($event);
		$this->assertTrue($event->getArgument('cancel'));
	}

	public function testTheUserClickingLogOutSwitchesBack(): void {
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->request('GET', '/logout', true, self::CLICK);
		$this->util->expects($this->once())->method('stopImpersonation')->willReturn(true);
		$this->util->expects($this->never())->method('endImpersonation');
		$event = new GenericEvent(null, ['cancel' => false]);
		$this->listener->onPreLogout($event);
		$this->assertTrue($event->getArgument('cancel'));
	}

	public static function logoutNotOpenedByTheUserProvider(): array {
		$click = self::CLICK;
		return [
			'fetch()' => [['Sec-Fetch-Mode' => 'cors', 'Sec-Fetch-Dest' => 'empty', 'Sec-Fetch-Site' => 'same-origin']],
			'fetch() with mode same-origin' => [['Sec-Fetch-Mode' => 'same-origin', 'Sec-Fetch-Dest' => 'empty', 'Sec-Fetch-Site' => 'same-origin']],
			'frame' => [['Sec-Fetch-Dest' => 'iframe'] + $click],
			'image' => [['Sec-Fetch-Mode' => 'no-cors', 'Sec-Fetch-Dest' => 'image', 'Sec-Fetch-Site' => 'same-origin']],
			'navigation a script started without a click' => [['Sec-Fetch-Mode' => 'navigate', 'Sec-Fetch-Dest' => 'document', 'Sec-Fetch-Site' => 'same-origin']],
			'only one of the headers' => [['Sec-Fetch-Site' => 'same-origin']],
			'user flag of another value' => [['Sec-Fetch-User' => '?0'] + $click],
			'upper case values' => [['Sec-Fetch-Mode' => 'NAVIGATE', 'Sec-Fetch-Dest' => 'DOCUMENT', 'Sec-Fetch-User' => '?1']],
		];
	}

	/**
	 * A script that runs in the impersonated session has the CSRF token of the page as well: a
	 * logout it sends ends the impersonation with a logout and does not switch back.
	 *
	 * @dataProvider logoutNotOpenedByTheUserProvider
	 * @param array<string, string> $headers
	 */
	public function testALogoutNotOpenedByTheUserLogsOut(array $headers): void {
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->request('GET', '/logout', true, $headers);
		$this->util->expects($this->never())->method('stopImpersonation');
		$this->util->expects($this->once())->method('endImpersonation')->with(Util::REASON_LOGOUT);
		$messages = [];
		$this->logger->method('warning')->willReturnCallback(function (string $message, array $context) use (&$messages) {
			$messages[] = [$message, $context];
		});
		$event = new GenericEvent(null, ['cancel' => false]);
		$this->listener->onPreLogout($event);
		$this->assertFalse($event->getArgument('cancel'));
		$this->assertCount(2, $messages);
		$this->assertStringContainsString('was not opened by the user as a page', $messages[0][0]);
		$this->assertSame('admin', $messages[0][1]['impersonator']);
		$this->assertSame('alice', $messages[0][1]['target']);
		$this->assertSame($headers['Sec-Fetch-Mode'] ?? '', $messages[0][1]['mode']);
	}

	public function testHeaderValuesAreLoggedAsOnePrintableLine(): void {
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->request('GET', '/logout', true, ['Sec-Fetch-Mode' => "cors\r\nforged line", 'Sec-Fetch-Dest' => \str_repeat('x', 500)]);
		$this->util->method('stopImpersonation')->willReturn(true);
		$contexts = [];
		$this->logger->method('warning')->willReturnCallback(function (string $message, array $context) use (&$contexts) {
			$contexts[] = $context;
		});
		$this->listener->onPreLogout(new GenericEvent(null, ['cancel' => false]));
		$this->assertSame('cors forged line', $contexts[0]['mode']);
		$this->assertLessThanOrEqual(64, \strlen($contexts[0]['dest']));
	}

	public function testUserLogoutThatCanNotSwitchBackLogsOut(): void {
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->request('GET', '/logout');
		$this->util->expects($this->once())->method('stopImpersonation')->willReturn(false);
		$this->util->expects($this->once())->method('endImpersonation')->with(Util::REASON_LOGOUT);
		$event = new GenericEvent(null, ['cancel' => false]);
		$this->listener->onPreLogout($event);
		$this->assertFalse($event->getArgument('cancel'));
	}

	public static function forcedLogoutProvider(): array {
		return [
			'session validation' => ['GET', '/apps/files/', true],
			'dav request' => ['PROPFIND', '/remote.php/webdav/', true],
			'post to logout' => ['POST', '/logout', true],
			'logout without CSRF token' => ['GET', '/logout', false],
		];
	}

	/**
	 * @dataProvider forcedLogoutProvider
	 */
	public function testForcedLogoutEndsTheImpersonation(string $method, string $path, bool $csrfOk): void {
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->request($method, $path, $csrfOk);
		$this->util->expects($this->never())->method('stopImpersonation');
		$this->util->expects($this->once())->method('endImpersonation')->with(Util::REASON_LOGOUT);
		$event = new GenericEvent(null, ['cancel' => false]);
		$this->listener->onPreLogout($event);
		$this->assertFalse($event->getArgument('cancel'));
	}

	public function testTheRecordedTargetIsLoggedEvenIfTheSessionHasNoUserAnymore(): void {
		$userSession = $this->createMock(IUserSession::class);
		$userSession->method('getUser')->willReturn(null);
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->util->method('getTargetUid')->willReturn('alice');
		$this->request('GET', '/apps/files/');
		$this->logger->expects($this->once())->method('warning')->with(
			$this->anything(),
			$this->callback(function (array $context) {
				return $context['target'] === 'alice';
			})
		);
		$listener = new LogoutListener($this->util, $userSession, $this->request, $this->logger);
		$listener->onPreLogout(new GenericEvent(null, ['cancel' => false]));
	}

	public function testALogoutWhosePathCanNotBeDeterminedIsNotASwitchBack(): void {
		$this->util->method('getImpersonatorUid')->willReturn('admin');
		$this->request->method('getMethod')->willReturn('GET');
		$this->request->method('getRawPathInfo')->willThrowException(new \Exception('unknown path'));
		$this->request->method('passesCSRFCheck')->willReturn(true);
		$this->util->expects($this->never())->method('stopImpersonation');
		$this->util->expects($this->once())->method('endImpersonation');
		$event = new GenericEvent(null, ['cancel' => false]);
		$this->listener->onPreLogout($event);
		$this->assertFalse($event->getArgument('cancel'));
	}
}
