using Icepick.Extensions;
using Syringe;
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;

namespace Icepick.Mods
{
	public class SDKInjector
	{
		[StructLayout( LayoutKind.Sequential, Pack = 8 )]
		struct SDKSettings
		{
			[CustomMarshalAs( CustomUnmanagedType.LPStr )] public string BasePath;
			public bool DeveloperMode;
		};

		// The EA app (and Steam, which hands off to it) can take a while to start, sign in and update before the game appears
		private const int DirectLaunchInjectionTimeout = 120;
		private const int SteamInjectionTimeout = 180;

		private const string TitanfallProcessName = "Titanfall2";
		private const string LaunchViaSteamUrl = "steam://run/1237970";
		private const string GameModuleName = "tier0.dll";
		private const int ErrorAccessDenied = 5;

		public const string SDKDllName = "TTF2SDK.dll";
		private const string SDKDataPath = @"data\";
		private const string InitializeFunction = "InitialiseSDK";

		public delegate void InjectorEventDelegate( string message = null );
		public static event InjectorEventDelegate OnLaunchingProcess;
		public static event InjectorEventDelegate OnInjectingIntoProcess;
		public static event InjectorEventDelegate OnInjectionComplete;
		public static event InjectorEventDelegate OnInjectionException;

		public static async void LaunchAndInject( Launcher launcher, string gamePath = null )
		{
			OnLaunchingProcess?.Invoke();

			// This is async void, so anything that escapes would take the whole launcher down. Report it instead.
			try
			{
				switch ( launcher )
				{
					case Launcher.EADesktop:
					case Launcher.Origin:
						ProcessStartInfo startInfo = new ProcessStartInfo( gamePath );
						startInfo.WorkingDirectory = Path.GetDirectoryName( gamePath );
						Process.Start( startInfo );
						await WatchAndInject( DirectLaunchInjectionTimeout );
						break;
					case Launcher.Steam:
						Process.Start( LaunchViaSteamUrl );
						await WatchAndInject( SteamInjectionTimeout );
						break;
					default:
						throw new NotImplementedException();
				}
			}
			catch ( Exception e )
			{
				ReportFailure( "Could not launch Titanfall 2: " + DescribeException( e ), "Launch Failed" );
			}
		}

		/// <summary>
		/// Waits for the real game process and injects into it.
		///
		/// Starting Titanfall2.exe ourselves only produces a short-lived stub: the game hands off to the EA app (or
		/// Origin), which starts the real process. That stub is our own child process, so it is skipped. Any other
		/// Titanfall2 process with the engine's tier0.dll loaded is the real one, whichever launcher started it - this
		/// avoids depending on the name of the launcher's process, which changes between Origin / EA Desktop / EA app versions.
		/// </summary>
		protected static async Task WatchAndInject( int injectionTimeout )
		{
			DateTime startTime = DateTime.Now;
			int ourProcessId = Process.GetCurrentProcess().Id;
			string lastProbeError = null;

			while ( (DateTime.Now - startTime).TotalSeconds < injectionTimeout )
			{
				foreach ( Process ttfProcess in Process.GetProcessesByName( TitanfallProcessName ) )
				{
					try
					{
						Process parent = ttfProcess.GetParentProcess(); // null if the parent has already exited
						if ( parent != null && parent.Id == ourProcessId )
						{
							continue; // the stub we started ourselves
						}

						bool tier0Loaded = false;
						bool alreadyInjected = false;
						foreach ( ProcessModule module in ttfProcess.Modules )
						{
							if ( module.ModuleName.Equals( GameModuleName, StringComparison.OrdinalIgnoreCase ) )
							{
								tier0Loaded = true;
							}
							else if ( module.ModuleName.Equals( SDKDllName, StringComparison.OrdinalIgnoreCase ) )
							{
								alreadyInjected = true;
							}
						}

						if ( alreadyInjected )
						{
							OnInjectionComplete?.Invoke();
							return;
						}

						if ( !tier0Loaded )
						{
							continue; // too early, the game hasn't loaded its engine yet
						}

						string parentName = parent != null ? parent.ProcessName : "none";
						OnInjectingIntoProcess?.Invoke( $"Titanfall2 process {ttfProcess.Id}, started by {parentName}" );
					}
					catch ( Exception e ) when ( e is Win32Exception || e is InvalidOperationException )
					{
						// Very common while the process is still starting ("only part of a ReadProcessMemory request
						// was completed"). Keep trying, and only mention it if we end up timing out.
						lastProbeError = e.Message + ( e is Win32Exception w ? ", Error Code " + w.NativeErrorCode : "" );
						continue;
					}

					// Past this point a failure is real, so stop instead of retrying (a retry could inject twice)
					try
					{
						InjectSDK( ttfProcess );
						OnInjectionComplete?.Invoke();
					}
					catch ( Exception e )
					{
						ReportFailure( "An exception occurred while injecting! " + DescribeException( e ), "Injection Failed" );
					}
					return;
				}

				await Task.Delay( 500 );
			}

			// Only reached if injection doesn't occur within the timeout period
			string timeoutError = $"Timed out after {injectionTimeout} seconds. Could not find a running Titanfall 2 process to inject into.";
			if ( lastProbeError != null )
			{
				timeoutError += " Last error: " + lastProbeError + ".";
				if ( lastProbeError.EndsWith( "Error Code " + ErrorAccessDenied ) )
				{
					timeoutError += " If the game or the EA app is running as administrator, run Icepick as administrator too.";
				}
			}
			ReportFailure( timeoutError, "Injection Failed" );
		}

		protected static void InjectSDK( Process targetProcess )
		{
			// Deliberately not disposed: disposing the Injector would eject the DLL again
			Injector syringe = new Injector( targetProcess );
			syringe.SetDLLSearchPath( AppDomain.CurrentDomain.BaseDirectory );
			syringe.InjectLibrary( SDKDllName );

			SDKSettings settings = new SDKSettings();
			settings.BasePath = Path.Combine( AppDomain.CurrentDomain.BaseDirectory, SDKDataPath );
			settings.DeveloperMode = Api.IcepickRegistry.ReadEnableDeveloperMode();
			syringe.CallExport( SDKDllName, InitializeFunction, settings );
		}

		private static string DescribeException( Exception e )
		{
			if ( e is Win32Exception win32 )
			{
				string text = win32.Message + ", Error Code " + win32.NativeErrorCode;
				if ( win32.NativeErrorCode == ErrorAccessDenied )
				{
					text += ". If the game or the EA app is running as administrator, run Icepick as administrator too.";
				}
				return text;
			}
			return e.Message;
		}

		private static void ReportFailure( string message, string title )
		{
			OnInjectionException?.Invoke( message );
			MessageBox.Show( message, title, MessageBoxButton.OK, MessageBoxImage.Exclamation );
		}
	}
}
