using System.Linq;
using System.Threading.Tasks;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Services.Peers;
using Microsoft.AspNetCore.Mvc;

namespace Deltanium.Blocker.Controllers
{
    /// <summary>Block exchange between Blockers: read the tip, read full blocks, and receive a new block.</summary>
    [ApiController]
    [Route("api/chain")]
    public class ChainController : ControllerBase
    {
        private readonly NodeState _state;
        private readonly PeerBlockAcceptor _acceptor;

        public ChainController(NodeState state, PeerBlockAcceptor acceptor)
        {
            _state = state;
            _acceptor = acceptor;
        }

        [HttpGet("tip")]
        public IActionResult Tip() => Ok(new ChainTip(_state.Height, _state.LatestBlockId));

        /// <summary>Full blocks (with every tx) from height <paramref name="from"/>, oldest first, at most 100.</summary>
        [HttpGet("blocks")]
        public IActionResult Blocks([FromQuery] long from = 0, [FromQuery] int limit = 50)
        {
            limit = limit is <= 0 or > 100 ? 50 : limit;
            return Ok(_state.Chain.Where(b => b.Height >= from).OrderBy(b => b.Height).Take(limit).ToList());
        }

        /// <summary>A peer announces a block it made. 200 when added (or already here); 409 when it does not extend this
        /// chain (this node catches up by itself); 400 when it breaks a rule.</summary>
        [HttpPost("blocks")]
        public async Task<IActionResult> Receive([FromBody] Block block)
        {
            if (block == null) return BadRequest(new { error = "block required" });
            var (verdict, reason) = await _acceptor.TryAcceptAsync(block);
            var tip = new ChainTip(_state.Height, _state.LatestBlockId);
            return verdict switch
            {
                PeerBlockVerdict.Accepted or PeerBlockVerdict.Known => Ok(new { verdict = verdict.ToString(), tip }),
                PeerBlockVerdict.Gap or PeerBlockVerdict.Fork => Conflict(new { verdict = verdict.ToString(), reason, tip }),
                _ => BadRequest(new { verdict = verdict.ToString(), reason, tip })
            };
        }
    }
}
