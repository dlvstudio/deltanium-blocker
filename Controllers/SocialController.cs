using System;
using System.Linq;
using Deltanium.Blocker.Services.Social;
using Microsoft.AspNetCore.Mvc;

namespace Deltanium.Blocker.Controllers
{
    /// <summary>
    /// Profiles and follows, read from this Blocker's chain (ProfileUpdate, Follow, Unfollow txs signed by the keys
    /// themselves). Public: everything here is on chain already.
    /// </summary>
    [ApiController]
    [Route("api/social")]
    public class SocialController : ControllerBase
    {
        private readonly SocialIndexService _social;

        public SocialController(SocialIndexService social) => _social = social;

        private static object View(SocialIndex i, SocialIndex.ProfileEntry? p, string pk) => new
        {
            publicKey = SocialTx.Key(pk),
            name = p?.Profile.Name,
            bio = p?.Profile.Bio,
            avatar = p?.Profile.Avatar,
            birthDate = p?.Profile.BirthDate,
            kem = p?.Profile.Kem,
            dsa = p?.Profile.Dsa,
            dsaBoundAt = p is { DsaBoundAt: > 0 } ? p.DsaBoundAt : (long?)null,
            // Q5: the key this one moved to (it signs nothing after rotatedAt), and the key it took over, if any.
            rotatedTo = i.RotationOf(pk)?.Successor,
            rotatedAt = i.RotationOf(pk)?.At,
            rotatedFrom = i.RotationInto(pk)?.From,
            currentKey = i.Resolve(pk),
            hasProfile = p != null,
            updatedAtHeight = p?.Height,
            updatedTx = p?.TxId,
            followers = i.FollowerCount(pk),
            following = i.FollowingCount(pk)
        };

        /// <summary>A key's profile. Every key has one to show: an empty profile when it never set one.</summary>
        [HttpGet("profile/{publicKey}")]
        public IActionResult Profile(string publicKey) => Ok(_social.Read(i => View(i, i.Profile(publicKey), publicKey)));

        [HttpGet("followers/{publicKey}")]
        public IActionResult Followers(string publicKey, [FromQuery] long sinceTimestamp = 0, [FromQuery] int limit = 500) =>
            Ok(_social.Read(i => i.Followers(publicKey, sinceTimestamp).Take(Math.Clamp(limit, 1, 5000))
                .Select(f => new { publicKey = f.PublicKey, name = i.Profile(f.PublicKey)?.Profile.Name, since = f.Timestamp, height = f.Height }).ToList()));

        [HttpGet("following/{publicKey}")]
        public IActionResult Following(string publicKey, [FromQuery] int limit = 500) =>
            Ok(_social.Read(i => i.Following(publicKey).Take(Math.Clamp(limit, 1, 5000))
                .Select(f => new { publicKey = f.PublicKey, name = i.Profile(f.PublicKey)?.Profile.Name, since = f.Timestamp, height = f.Height }).ToList()));

        /// <summary>Does <paramref name="follower"/> follow <paramref name="target"/> on chain? (Central asks this before
        /// handing out a private post's rekey.)</summary>
        [HttpGet("follows/{follower}/{target}")]
        public IActionResult Follows(string follower, string target) =>
            Ok(_social.Read(i => new { follower = SocialTx.Key(follower), target = SocialTx.Key(target), follows = i.Follows(follower, target), height = i.ProcessedHeight }));

        [HttpGet("search")]
        public IActionResult Search([FromQuery] string q, [FromQuery] int limit = 20) =>
            Ok(_social.Read(i => i.Search(q ?? "", Math.Clamp(limit, 1, 100)).Select(p => View(i, p, p.PublicKey)).ToList()));

        [HttpGet("recent")]
        public IActionResult Recent([FromQuery] int limit = 20) =>
            Ok(_social.Read(i => i.Recent(Math.Clamp(limit, 1, 100)).Select(p => View(i, p, p.PublicKey)).ToList()));
    }
}
