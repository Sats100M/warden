import './style.css'

/* One idea, executed once: a subtle reveal as sections enter.
   No looping demos, no staggered choreography, no parallax. */

const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
const items = [...document.querySelectorAll('.reveal')]

if (reduced || !('IntersectionObserver' in window)) {
  items.forEach((el) => el.classList.add('in'))
} else {
  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return
        e.target.classList.add('in')
        io.unobserve(e.target)
      })
    },
    { rootMargin: '0px 0px -10% 0px', threshold: 0.15 }
  )
  items.forEach((el) => io.observe(el))
}
