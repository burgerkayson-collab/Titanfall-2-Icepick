using System;
using System.Collections.Generic;
namespace Icepick.Api
{
    public static class ApiRoutes
    {
		// titanfallmods.com is permanently offline, so the project's GitHub organisation is the home page now.
		// (The old Discord invite, https://discord.gg/Hw3A6ZKgy7, could not be verified and was removed from the menu.)
		private const string ProjectUrl = "https://github.com/Titanfall-Mods";

		public static string GetSite()
		{
			return ProjectUrl;
		}
	}
}
